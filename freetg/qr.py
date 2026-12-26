"""Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC-L, Versions 1-8)."""

from __future__ import annotations

from typing import List, Tuple

# (version, total_data_cw, ec_cw_per_block, num_blocks, align_centers)
_VERSION_SPECS: Tuple[Tuple[int, int, int, int, Tuple[int, ...]], ...] = (
    (1, 19, 7, 1, ()),
    (2, 34, 10, 1, (6, 18)),
    (3, 55, 15, 1, (6, 22)),
    (4, 80, 20, 1, (6, 26)),
    (5, 108, 26, 1, (6, 30)),
    (6, 136, 18, 2, (6, 34)),
    (7, 156, 20, 2, (6, 22, 38)),
    (8, 194, 24, 2, (6, 24, 42)),
)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return res


def _rs_generator(degree: int) -> List[int]:
    poly = [1]
    root = 1
    for _ in range(degree):
        nxt = [0] * (len(poly) + 1)
        for i, coeff in enumerate(poly):
            nxt[i] ^= coeff
            nxt[i + 1] ^= _gf_mul(coeff, root)
        poly = nxt
        root = _gf_mul(root, 2)
    return poly


def _rs_remainder(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(ec_len):
            rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _bch_format_bits(ecc_bits: int, mask: int) -> int:
    data = ((ecc_bits & 0x3) << 3) | (mask & 0x7)
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(version: int) -> int:
    rem = version << 12
    for shift in range(5, -1, -1):
        if rem & (1 << (shift + 12)):
            rem ^= 0x1F25 << shift
    return (version << 12) | rem


def _mask_cond(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _penalty(mat: List[List[bool]]) -> int:
    n = len(mat)
    score = 0
    # Rule 1: 5+ consecutive same-color modules in rows/cols
    for r in range(n):
        run_c = mat[r][0]
        run_len = 1
        for c in range(1, n):
            if mat[r][c] == run_c:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_c = mat[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)
    for c in range(n):
        run_c = mat[0][c]
        run_len = 1
        for r in range(1, n):
            if mat[r][c] == run_c:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_c = mat[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)
    # Rule 2: 2x2 same-color blocks
    for r in range(n - 1):
        for c in range(n - 1):
            v = mat[r][c]
            if mat[r][c + 1] == v and mat[r + 1][c] == v and mat[r + 1][c + 1] == v:
                score += 3
    # Rule 3: Finder-like 1:1:3:1:1 patterns
    pat1 = (True, False, True, True, True, False, True, False, False, False, False)
    pat2 = (False, False, False, False, True, False, True, True, True, False, True)
    for r in range(n):
        row = mat[r]
        for c in range(n - 10):
            seg = tuple(row[c : c + 11])
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(n):
        col = [mat[r][c] for r in range(n)]
        for r in range(n - 10):
            seg = tuple(col[r : r + 11])
            if seg == pat1 or seg == pat2:
                score += 40
    # Rule 4: Dark/light balance
    dark = sum(1 for r in range(n) for c in range(n) if mat[r][c])
    pct = (dark * 100) / (n * n)
    score += int(abs(pct - 50) // 5) * 10
    return score


def _place_format(mat: List[List[bool]], mask: int) -> None:
    n = len(mat)
    bits = _bch_format_bits(0b01, mask)  # ECC Level L = 01
    # Top-left around finder (bits 14..0 -> MSB to LSB)
    tl_coords = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    for i, (r, c) in enumerate(tl_coords):
        mat[r][c] = bool((bits >> (14 - i)) & 1)
    # Bottom-left (bits 14..8) & top-right (bits 7..0)
    for i in range(7):
        mat[n - 1 - i][8] = bool((bits >> (14 - i)) & 1)
    for i in range(8):
        mat[8][n - 8 + i] = bool((bits >> (7 - i)) & 1)


def encode_qr_matrix(text: str) -> List[List[bool]]:
    """Encode UTF-8 text into a square boolean QR matrix (True = dark module)."""
    payload = text.encode("utf-8")
    spec = None
    for s in _VERSION_SPECS:
        # 4-bit mode + 8-bit length + data <= total_data_cw * 8
        if len(payload) <= s[1] - 2:
            spec = s
            break
    if spec is None:
        raise ValueError(f"QR payload too long ({len(payload)} bytes; max 192)")

    version, total_data_cw, ec_len, num_blocks, align_centers = spec
    size = 17 + 4 * version

    # 1. Encode bit stream: Byte mode (0100) + 8-bit length + bytes + terminator + pad bytes
    bits: List[int] = []

    def _append_bits(val: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _append_bits(0b0100, 4)
    _append_bits(len(payload), 8)
    for b in payload:
        _append_bits(b, 8)

    cap_bits = total_data_cw * 8
    term = min(4, cap_bits - len(bits))
    _append_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: List[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        data_cw.append(val)

    pad_cycle = (0xEC, 0x11)
    pi = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_cycle[pi])
        pi ^= 1

    # 2. Split into blocks, compute RS ECC, and interleave
    blk_len = total_data_cw // num_blocks
    data_blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    for b in range(num_blocks):
        chunk = data_cw[b * blk_len : (b + 1) * blk_len]
        data_blocks.append(chunk)
        ec_blocks.append(_rs_remainder(chunk, ec_len))

    stream_bytes: List[int] = []
    for i in range(blk_len):
        for blk in data_blocks:
            stream_bytes.append(blk[i])
    for i in range(ec_len):
        for ec in ec_blocks:
            stream_bytes.append(ec[i])

    stream_bits: List[int] = []
    for byte in stream_bytes:
        for shift in range(7, -1, -1):
            stream_bits.append((byte >> shift) & 1)

    # 3. Build function patterns & reserve mask
    mat = [[False] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = dark
            reserved[r][c] = True

    # Finders + separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    is_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set_func(r, c, in_outer and (is_border or in_center))

    # Timing patterns
    for i in range(8, size - 8):
        _set_func(6, i, i % 2 == 0)
        _set_func(i, 6, i % 2 == 0)

    # Alignment patterns
    for ar in align_centers:
        for ac in align_centers:
            if reserved[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(ar + dr, ac + dc, dark)

    # Reserve format areas + dark module
    for i in range(9):
        reserved[8][i] = True
        reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
        reserved[size - 1 - i][8] = True
    _set_func(size - 8, 8, True)

    # Version info for V7+
    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            dark = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            _set_func(r, c, dark)
            _set_func(c, r, dark)

    # 4. Place data bits in 2-column zigzag
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    val = stream_bits[bit_idx] if bit_idx < len(stream_bits) else 0
                    bit_idx += 1
                    mat[r][c] = bool(val)
        col -= 2
        upward = not upward

    # 5. Evaluate all 8 masks and pick the lowest penalty
    best_mat: List[List[bool]] = mat
    best_score = 10**9
    for mask in range(8):
        cand = [row[:] for row in mat]
        for r in range(size):
            for c in range(size):
                if not reserved[r][c] and _mask_cond(mask, r, c):
                    cand[r][c] = not cand[r][c]
        _place_format(cand, mask)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand

    return best_mat
