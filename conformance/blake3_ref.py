"""BLAKE3-256 in pure Python — reference implementation for the synkty conformance decoder.

Why hand-rolled: no blake3 module and no b3sum binary on this host, and installing one needs the
operator's GO. The protocol document names BLAKE3 as a convention, so the decoder needs a
correct implementation, not an approximation.

Scope: unkeyed hashing, 32-byte output (all the protocol uses). The tree structure follows the
BLAKE3 reference: 1024-byte chunks, 64-byte blocks, parent nodes of two chaining values, ROOT flag
on the final compression. Self-test at the bottom pins the two published vectors this file was
written against (empty input and "abc"); the §1.9 device-id vector is a third, independent check
in vectors.py, because it exercises the id derivation rather than just the hash.
"""
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def _schedule():
    """Round r uses m[perm^r]. Derived, not typed: a hand-copied table was wrong from round 3 on and
    the all-zero-message vector could not catch it (every permutation of zeros is identical)."""
    rows = [list(range(16))]
    for _ in range(6):
        prev = rows[-1]
        rows.append([prev[MSG_PERMUTATION[i]] for i in range(16)])
    return rows


MSG_SCHEDULE = _schedule()

CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3

CHUNK_LEN = 1024
BLOCK_LEN = 64
MASK = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def _compress(cv, block_words, counter, block_len, flags):
    state = list(cv) + IV[0:4] + [counter & MASK, (counter >> 32) & MASK, block_len, flags]
    m = block_words
    for r in range(7):
        s = MSG_SCHEDULE[r]

        def g(a, b, c, d, mx, my):
            state[a] = (state[a] + state[b] + mx) & MASK
            state[d] = _rotr(state[d] ^ state[a], 16)
            state[c] = (state[c] + state[d]) & MASK
            state[b] = _rotr(state[b] ^ state[c], 12)
            state[a] = (state[a] + state[b] + my) & MASK
            state[d] = _rotr(state[d] ^ state[a], 8)
            state[c] = (state[c] + state[d]) & MASK
            state[b] = _rotr(state[b] ^ state[c], 7)

        g(0, 4, 8, 12, m[s[0]], m[s[1]])
        g(1, 5, 9, 13, m[s[2]], m[s[3]])
        g(2, 6, 10, 14, m[s[4]], m[s[5]])
        g(3, 7, 11, 15, m[s[6]], m[s[7]])
        g(0, 5, 10, 15, m[s[8]], m[s[9]])
        g(1, 6, 11, 12, m[s[10]], m[s[11]])
        g(2, 7, 8, 13, m[s[12]], m[s[13]])
        g(3, 4, 9, 14, m[s[14]], m[s[15]])

    return [state[i] ^ state[i + 8] for i in range(8)] + [state[i + 8] ^ cv[i] for i in range(8)]


def _words(block):
    block = block + b"\x00" * (BLOCK_LEN - len(block))
    return [int.from_bytes(block[i * 4:i * 4 + 4], "little") for i in range(16)]


class _Output:
    """One compression's worth of state: chaining value, or, with ROOT, the hash itself."""

    __slots__ = ("cv", "block_words", "counter", "block_len", "flags")

    def __init__(self, cv, block_words, counter, block_len, flags):
        self.cv, self.block_words = list(cv), block_words
        self.counter, self.block_len, self.flags = counter, block_len, flags

    def chaining_value(self):
        return _compress(self.cv, self.block_words, self.counter, self.block_len, self.flags)[:8]

    def root_bytes(self, length=32):
        out = b""
        counter = 0
        while len(out) < length:                       # 64 bytes per compression, XOF-style
            words = _compress(self.cv, self.block_words, counter, self.block_len, self.flags | ROOT)
            out += b"".join(w.to_bytes(4, "little") for w in words[:16])
            counter += 1
        return out[:length]


def _chunk_output(chunk, chunk_counter):
    """Output for a whole chunk (at most 1024 bytes); the last block carries CHUNK_END."""
    blocks = [chunk[i:i + BLOCK_LEN] for i in range(0, len(chunk), BLOCK_LEN)] or [b""]
    cv = IV
    for i, b in enumerate(blocks[:-1]):
        flags = CHUNK_START if i == 0 else 0
        cv = _compress(cv, _words(b), chunk_counter, BLOCK_LEN, flags)[:8]
    last = blocks[-1]
    flags = CHUNK_END | (CHUNK_START if len(blocks) == 1 else 0)
    return _Output(cv, _words(last), chunk_counter, len(last), flags)


def _parent_output(left_cv, right_cv):
    return _Output(IV, list(left_cv) + list(right_cv), 0, BLOCK_LEN, PARENT)


def blake3(data: bytes, length: int = 32) -> bytes:
    if len(data) <= CHUNK_LEN:
        return _chunk_output(data, 0).root_bytes(length)
    chunks = [data[i:i + CHUNK_LEN] for i in range(0, len(data), CHUNK_LEN)]
    stack = []                                        # chaining values of completed subtrees
    for i, ch in enumerate(chunks[:-1]):
        cv = _chunk_output(ch, i).chaining_value()
        total = i + 1
        while total & 1 == 0:
            cv = _parent_output(stack.pop(), cv).chaining_value()
            total >>= 1
        stack.append(cv)
    out = _chunk_output(chunks[-1], len(chunks) - 1)
    while stack:
        out = _parent_output(stack.pop(), out.chaining_value())
    return out.root_bytes(length)


def _selftest():
    """Two published vectors. A failure here means the hash is wrong and nothing else can be trusted."""
    cases = [
        (b"", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
        (b"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
    ]
    bad = [(len(d), h, blake3(d).hex()) for d, h in cases if blake3(d).hex() != h]
    return bad


if __name__ == "__main__":
    bad = _selftest()
    print("blake3 selftest:", "PASS" if not bad else f"FAIL {bad}")
