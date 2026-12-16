package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// qr encoder verification (phase 2b.1). the strongest check here is a
// decode round-trip written from the reader's side: parse the format
// bits (mask + ECC level + BCH), unmask, read codewords back out of
// the zigzag, deinterleave blocks, verify every block's reed-solomon
// syndromes are zero, then parse mode/count/payload and the pad bytes.
// a matrix that survives that is a scannable qr code carrying exactly
// the input, whatever mask the penalty rules picked.
//
// cross-check done at build time (not a repo dependency): segno 1.6.6
// (python, /tmp only) produced byte-identical matrices for full-
// capacity inputs at versions 1,2,3,4,5,6,7,8,9,10 with the same mask
// forced, including the enrollment url pinned by hash below. for
// under-capacity inputs segno inserts an extra 0x00 codeword before
// the EC/11 pads; this encoder follows the spec text (terminator,
// zero-pad to a codeword boundary only, then EC/11), as does
// qrcodegen. decoders ignore pad content either way.

func TestQRDataCodewordsVector(t *testing.T) {
	// hand-computed: "A" byte mode v1: 0100 | 00000001 | 01000001 |
	// terminator 0000 -> 40 14 10, then EC/11 pads to 16 codewords.
	got := qrDataCodewords([]byte("A"), 1)
	want := []byte{0x40, 0x14, 0x10, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec}
	if len(got) != len(want) {
		t.Fatalf("data codewords len %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("data codeword %d = %02x, want %02x (all: % x)", i, got[i], want[i], got)
		}
	}
}

func TestQRVersionSelection(t *testing.T) {
	cases := []struct {
		n       int
		version int
	}{
		{1, 1}, {14, 1}, {15, 2}, {26, 2}, {27, 3}, {42, 3}, {43, 4},
		{62, 4}, {63, 5}, {84, 5}, {85, 6}, {106, 6}, {107, 7},
		{122, 7}, {123, 8}, {152, 8}, {153, 9}, {180, 9}, {181, 10},
		{213, 10},
	}
	for _, tc := range cases {
		q, err := encodeQR(strings.Repeat("x", tc.n))
		if err != nil {
			t.Fatalf("%d bytes: %v", tc.n, err)
		}
		if q.version != tc.version || q.size != tc.version*4+17 {
			t.Fatalf("%d bytes: version %d size %d, want v%d", tc.n, q.version, q.size, tc.version)
		}
	}
	if _, err := encodeQR(strings.Repeat("x", 214)); err == nil {
		t.Fatal("214 bytes accepted past v10-M capacity")
	}
	if _, err := encodeQR(""); err == nil {
		t.Fatal("empty text accepted")
	}
	// the two urls the cli actually prints
	for url, wantVersion := range map[string]int{
		"https://approve.casuconsulto.click/?notify=1":                   4,
		"https://approve.casuconsulto.click/?enroll=enroll-0123456789ab": 4,
	} {
		q, err := encodeQR(url)
		if err != nil || q.version != wantVersion {
			t.Fatalf("%s: version %v err %v, want v%d", url, q, err, wantVersion)
		}
	}
}

// qrFunctionMap marks function modules from the reader's side.
func qrFunctionMap(size, version int) [][]bool {
	f := make([][]bool, size)
	for i := range f {
		f[i] = make([]bool, size)
	}
	for i := 0; i < size; i++ {
		f[i][6], f[6][i] = true, true
	}
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := c[0]+dx, c[1]+dy
				if 0 <= x && x < size && 0 <= y && y < size {
					f[y][x] = true
				}
			}
		}
	}
	centers := qrAlignmentCenters[version-1]
	for i, cy := range centers {
		for j, cx := range centers {
			if (i == 0 && j == 0) || (i == 0 && j == len(centers)-1) || (i == len(centers)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					f[cy+dy][cx+dx] = true
				}
			}
		}
	}
	for i := 0; i < 9; i++ {
		f[8][i], f[i][8] = true, true
	}
	for i := 0; i < 8; i++ {
		f[8][size-1-i] = true
		f[size-1-i][8] = true
	}
	if version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				f[i][size-11+j] = true
				f[size-11+j][i] = true
			}
		}
	}
	return f
}

// qrDecodeForTest reads a matrix back to its payload, verifying format
// BCH, ECC level, block syndromes, and pad structure along the way.
func qrDecodeForTest(t *testing.T, q *qrCode) string {
	t.Helper()
	size, version := q.size, q.version
	// format bits, first copy
	pos := [][2]int{{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8}, {7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8}}
	bits := 0
	for i, p := range pos {
		if q.dark[p[1]][p[0]] {
			bits |= 1 << i
		}
	}
	unmasked := bits ^ 0x5412
	data5 := unmasked >> 10
	if ecc := data5 >> 3; ecc != 0 {
		t.Fatalf("format ECC indicator %02b, want 00 (M)", ecc)
	}
	mask := data5 & 0b111
	// BCH check: recompute the 10 check bits from the 5 data bits
	rem := data5
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	if rem != unmasked&0x3ff {
		t.Fatalf("format BCH mismatch: data %05b check %010b recomputed %010b", data5, unmasked&0x3ff, rem)
	}
	if !q.dark[size-8][8] {
		t.Fatal("dark module not dark")
	}
	// finder sanity
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		if !q.dark[c[1]][c[0]] || q.dark[c[1]-2][c[0]] || !q.dark[c[1]-3][c[0]] {
			t.Fatalf("finder pattern at %v malformed", c)
		}
	}
	// unmask + zigzag readout
	function := qrFunctionMap(size, version)
	var stream []bool
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !function[y][x] {
					bit := q.dark[y][x]
					if qrMaskBit(mask, x, y) {
						bit = !bit
					}
					stream = append(stream, bit)
				}
			}
		}
	}
	info := qrBlockTableM[version-1]
	totalCW := info.dataCodewords() + info.ecPerBlock*info.numBlocks()
	if len(stream) != totalCW*8+qrRemainderBits[version-1] {
		t.Fatalf("data modules %d, want %d codewords + %d remainder bits", len(stream), totalCW, qrRemainderBits[version-1])
	}
	codewords := make([]byte, totalCW)
	for i := range codewords {
		for j := 0; j < 8; j++ {
			if stream[i*8+j] {
				codewords[i] |= 1 << (7 - j)
			}
		}
	}
	// deinterleave into blocks
	type block struct{ data, ecc []byte }
	var blocks []block
	for _, group := range []struct{ count, size int }{{info.group1Blocks, info.group1Data}, {info.group2Blocks, info.group2Data}} {
		for i := 0; i < group.count; i++ {
			blocks = append(blocks, block{data: make([]byte, group.size), ecc: make([]byte, info.ecPerBlock)})
		}
	}
	idx := 0
	maxData := info.group1Data
	if info.group2Data > maxData {
		maxData = info.group2Data
	}
	for i := 0; i < maxData; i++ {
		for bi := range blocks {
			if i < len(blocks[bi].data) {
				blocks[bi].data[i] = codewords[idx]
				idx++
			}
		}
	}
	for i := 0; i < info.ecPerBlock; i++ {
		for bi := range blocks {
			blocks[bi].ecc[i] = codewords[idx]
			idx++
		}
	}
	// RS syndrome check with a test-local GF(256): the block polynomial
	// must vanish at alpha^0 .. alpha^(ec-1)
	exp := make([]byte, 512)
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = byte(x)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		exp[i] = exp[i-255]
	}
	log := make([]byte, 256)
	for i := 0; i < 255; i++ {
		log[exp[i]] = byte(i)
	}
	mul := func(a, b byte) byte {
		if a == 0 || b == 0 {
			return 0
		}
		return exp[int(log[a])+int(log[b])]
	}
	var dataCW []byte
	for bi, b := range blocks {
		full := append(append([]byte{}, b.data...), b.ecc...)
		for root := 0; root < info.ecPerBlock; root++ {
			// horner evaluation at alpha^root
			var acc byte
			for _, cw := range full {
				acc = mul(acc, exp[root]) ^ cw
			}
			if acc != 0 {
				t.Fatalf("block %d syndrome at alpha^%d = %02x, want 0", bi, root, acc)
			}
		}
		dataCW = append(dataCW, b.data...)
	}
	// parse mode / count / payload / pads
	bitAt := func(i int) int {
		if dataCW[i/8]>>(7-i%8)&1 == 1 {
			return 1
		}
		return 0
	}
	readBits := func(start, n int) int {
		v := 0
		for i := 0; i < n; i++ {
			v = v<<1 | bitAt(start+i)
		}
		return v
	}
	if mode := readBits(0, 4); mode != 0b0100 {
		t.Fatalf("mode %04b, want 0100 byte", mode)
	}
	countBits := qrCountBits(version)
	count := readBits(4, countBits)
	payload := make([]byte, count)
	for i := range payload {
		payload[i] = byte(readBits(4+countBits+i*8, 8))
	}
	// terminator + alignment zeros, then EC/11 pads
	posBits := 4 + countBits + count*8
	capacityBits := len(dataCW) * 8
	term := capacityBits - posBits
	if term > 4 {
		term = 4
	}
	for i := 0; i < term; i++ {
		if bitAt(posBits+i) != 0 {
			t.Fatal("terminator bit set")
		}
	}
	posBits += term
	for posBits%8 != 0 {
		if bitAt(posBits) != 0 {
			t.Fatal("alignment pad bit set")
		}
		posBits++
	}
	for pad := byte(0xec); posBits < capacityBits; pad ^= 0xec ^ 0x11 {
		if got := byte(readBits(posBits, 8)); got != pad {
			t.Fatalf("pad codeword at bit %d = %02x, want %02x", posBits, got, pad)
		}
		posBits += 8
	}
	return string(payload)
}

func TestQRDecodeRoundTrip(t *testing.T) {
	inputs := []string{
		"A",
		"HELLO WORLD",
		"https://approve.casuconsulto.click/?notify=1",
		"https://approve.casuconsulto.click/?enroll=enroll-0123456789ab",
		strings.Repeat("x", 80),
		strings.Repeat("y", 85),  // v6, 4 blocks
		strings.Repeat("z", 122), // v7, version info
		strings.Repeat("w", 180), // v9, two block groups
		strings.Repeat("v", 213), // v10 max, 16-bit count
		"mixed CASE 123 !@# $%^&*()_+-=[]{};:,.<>?/~`",
	}
	for _, in := range inputs {
		q, err := encodeQR(in)
		if err != nil {
			t.Fatalf("encode %q: %v", in, err)
		}
		if got := qrDecodeForTest(t, q); got != in {
			t.Fatalf("round trip: got %q, want %q", got, in)
		}
	}
}

func TestQRMatrixHashPin(t *testing.T) {
	// enrollment url at full v4 capacity; this exact matrix matched
	// segno's output module-for-module at build time (see file header).
	q, err := encodeQR("https://approve.casuconsulto.click/?enroll=enroll-0123456789ab")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for y := 0; y < q.size; y++ {
		for x := 0; x < q.size; x++ {
			if q.dark[y][x] {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	if got := hex.EncodeToString(sum[:]); got != "7d7c4efed91939875aef35af0f7ab449ffafd3b4b635f0730e4e9e3cf76e3245" {
		t.Fatalf("matrix hash = %s, want pinned segno-matched hash", got)
	}
}

func TestQRRenderHalfBlock(t *testing.T) {
	q, err := encodeQR("https://approve.casuconsulto.click/?notify=1")
	if err != nil {
		t.Fatal(err)
	}
	rendered := q.renderHalfBlock()
	lines := strings.Split(rendered, "\n")
	dim := q.size + 8 // 4-module quiet zone each side
	wantLines := (dim + 1) / 2
	if len(lines) != wantLines {
		t.Fatalf("render lines %d, want %d", len(lines), wantLines)
	}
	for i, line := range lines {
		if n := len([]rune(line)); n != dim {
			t.Fatalf("line %d width %d runes, want %d", i, n, dim)
		}
	}
	// quiet zone: first two lines are all light modules = full blocks
	for _, line := range lines[:2] {
		if strings.Trim(line, "█") != "" {
			t.Fatalf("quiet zone line not solid: %q", line)
		}
	}
	// glyph mapping on a synthetic 2x2: dark light / light dark
	synth := &qrCode{version: 1, size: 2, dark: [][]bool{{true, false}, {false, true}}}
	out := synth.renderHalfBlock()
	// module row pair (quiet rows aside) must contain ▄ then ▀ pattern
	if !strings.Contains(out, "▄▀") {
		t.Fatalf("synthetic render missing expected half-block pair:\n%s", out)
	}
}
