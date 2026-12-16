package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// terminal qr codes (phase 2b.1), stdlib only: no new dependencies for
// a trust-root binary just to draw squares. byte mode, error correction
// level M, versions 1-10 (byte capacity 14..213), which covers approve
// urls (~80 chars) with room to spare. the encoder follows the qr spec
// construction (mode/count/data bitstream, pad bytes, reed-solomon over
// GF(256) with primitive 0x11d, block interleaving, function patterns,
// mask evaluation by the standard penalty rules, BCH format/version
// info). qr_test.go verifies it by decoding the matrix back — format
// bits, unmasking, zigzag readout, deinterleaving, RS syndrome check,
// payload parse — and against hand-computed data codewords.
//
// rendering is half-block characters with a 4-module quiet zone. the
// polarity assumes a dark terminal background (powershell / windows
// terminal default): light modules are drawn as block glyphs in the
// foreground color, dark modules are the background showing through.
// on a light terminal the code is inverted, which most phone cameras
// still scan; the url is always printed in text beside it regardless,
// so the qr is a convenience, never the only path.

type qrCode struct {
	version int
	size    int
	dark    [][]bool // dark[y][x]
}

// qrBlockTable is the ECC-M block structure per version: error
// correction codewords per block, then group 1 / group 2 block counts
// and data codewords per block. total codewords = data + ec*blocks.
type qrBlockInfo struct {
	ecPerBlock   int
	group1Blocks int
	group1Data   int
	group2Blocks int
	group2Data   int
}

var qrBlockTableM = []qrBlockInfo{
	{10, 1, 16, 0, 0},  // v1,  data 16,  byte capacity 14
	{16, 1, 28, 0, 0},  // v2,  data 28,  capacity 26
	{26, 1, 44, 0, 0},  // v3,  data 44,  capacity 42
	{18, 2, 32, 0, 0},  // v4,  data 64,  capacity 62
	{24, 2, 43, 0, 0},  // v5,  data 86,  capacity 84
	{16, 4, 27, 0, 0},  // v6,  data 108, capacity 106
	{18, 4, 31, 0, 0},  // v7,  data 124, capacity 122
	{22, 2, 38, 2, 39}, // v8,  data 154, capacity 152
	{22, 3, 36, 2, 37}, // v9,  data 182, capacity 180
	{26, 4, 43, 1, 44}, // v10, data 216, capacity 213 (16-bit count)
}

var qrAlignmentCenters = [][]int{
	{},          // v1
	{6, 18},     // v2
	{6, 22},     // v3
	{6, 26},     // v4
	{6, 30},     // v5
	{6, 34},     // v6
	{6, 22, 38}, // v7
	{6, 24, 42}, // v8
	{6, 26, 46}, // v9
	{6, 28, 50}, // v10
}

var qrRemainderBits = []int{0, 7, 7, 7, 7, 7, 0, 0, 0, 0} // v1..v10

func (b qrBlockInfo) dataCodewords() int {
	return b.group1Blocks*b.group1Data + b.group2Blocks*b.group2Data
}

func (b qrBlockInfo) numBlocks() int { return b.group1Blocks + b.group2Blocks }

// qrCountBits is the byte-mode character count field width.
func qrCountBits(version int) int {
	if version >= 10 {
		return 16
	}
	return 8
}

// encodeQR encodes text (as utf-8 bytes) at the smallest version that
// fits, ECC M.
func encodeQR(text string) (*qrCode, error) {
	data := []byte(text)
	if len(data) == 0 {
		return nil, errors.New("qr: empty text")
	}
	version := 0
	for v := 1; v <= len(qrBlockTableM); v++ {
		capacityBits := qrBlockTableM[v-1].dataCodewords() * 8
		if 4+qrCountBits(v)+len(data)*8 <= capacityBits {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, fmt.Errorf("qr: %d bytes exceeds version 10 ECC-M byte capacity (213)", len(data))
	}
	dataCW := qrDataCodewords(data, version)
	allCW := qrInterleave(dataCW, version)
	return qrDrawMatrix(allCW, version), nil
}

// qrDataCodewords builds the padded data codeword stream: mode 0100,
// count, payload bytes, terminator, byte alignment, EC/11 pad bytes.
func qrDataCodewords(data []byte, version int) []byte {
	capacityBits := qrBlockTableM[version-1].dataCodewords() * 8
	var bits []bool
	appendBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (val>>i)&1 == 1)
		}
	}
	appendBits(0b0100, 4) // byte mode
	appendBits(len(data), qrCountBits(version))
	for _, b := range data {
		appendBits(int(b), 8)
	}
	// terminator and byte alignment
	term := capacityBits - len(bits)
	if term > 4 {
		term = 4
	}
	appendBits(0, term)
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	// pad bytes alternate 0xEC, 0x11
	for pad := 0xEC; len(bits) < capacityBits; pad ^= 0xEC ^ 0x11 {
		appendBits(pad, 8)
	}
	out := make([]byte, len(bits)/8)
	for i, bit := range bits {
		if bit {
			out[i/8] |= 1 << (7 - i%8)
		}
	}
	return out
}

// --- reed-solomon over GF(256), primitive polynomial 0x11d ---

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[byte(x)] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMultiply(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// qrRSDivisor returns the generator polynomial coefficients (highest
// degree first, leading 1 omitted) for the given ECC length.
func qrRSDivisor(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < len(result); j++ {
			result[j] = gfMultiply(result[j], root)
			if j+1 < len(result) {
				result[j] ^= result[j+1]
			}
		}
		root = gfMultiply(root, 0x02)
	}
	return result
}

func qrRSRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i, coef := range divisor {
			result[i] ^= gfMultiply(coef, factor)
		}
	}
	return result
}

// qrInterleave splits data codewords into blocks, computes each
// block's ECC, and interleaves data then ECC codewords column-wise.
func qrInterleave(dataCW []byte, version int) []byte {
	info := qrBlockTableM[version-1]
	divisor := qrRSDivisor(info.ecPerBlock)
	type block struct{ data, ecc []byte }
	var blocks []block
	offset := 0
	for _, group := range []struct{ count, size int }{
		{info.group1Blocks, info.group1Data},
		{info.group2Blocks, info.group2Data},
	} {
		for i := 0; i < group.count; i++ {
			d := dataCW[offset : offset+group.size]
			offset += group.size
			blocks = append(blocks, block{d, qrRSRemainder(d, divisor)})
		}
	}
	var out []byte
	maxData := info.group1Data
	if info.group2Data > maxData {
		maxData = info.group2Data
	}
	for i := 0; i < maxData; i++ {
		for _, b := range blocks {
			if i < len(b.data) {
				out = append(out, b.data[i])
			}
		}
	}
	for i := 0; i < info.ecPerBlock; i++ {
		for _, b := range blocks {
			out = append(out, b.ecc[i])
		}
	}
	return out
}

// --- matrix construction ---

type qrMatrix struct {
	version  int
	size     int
	dark     [][]bool
	function [][]bool
}

func qrDrawMatrix(codewords []byte, version int) *qrCode {
	size := version*4 + 17
	m := &qrMatrix{version: version, size: size}
	m.dark = make([][]bool, size)
	m.function = make([][]bool, size)
	for i := range m.dark {
		m.dark[i] = make([]bool, size)
		m.function[i] = make([]bool, size)
	}
	m.drawFunctionPatterns()

	// data bits: codewords MSB-first plus remainder bits (zero)
	var bits []bool
	for _, b := range codewords {
		for i := 7; i >= 0; i-- {
			bits = append(bits, (b>>i)&1 == 1)
		}
	}
	for i := 0; i < qrRemainderBits[version-1]; i++ {
		bits = append(bits, false)
	}
	m.placeData(bits)

	// choose the mask with the lowest penalty score; ties go to the
	// lowest mask number, deterministically.
	bestMask, bestPenalty := 0, -1
	var bestDark [][]bool
	for mask := 0; mask < 8; mask++ {
		m.applyMask(mask)
		m.drawFormatBits(mask)
		penalty := m.penaltyScore()
		if bestPenalty < 0 || penalty < bestPenalty {
			bestMask, bestPenalty = mask, penalty
			bestDark = make([][]bool, size)
			for i := range m.dark {
				bestDark[i] = append([]bool{}, m.dark[i]...)
			}
		}
		m.applyMask(mask) // xor again to undo
	}
	_ = bestMask
	return &qrCode{version: version, size: size, dark: bestDark}
}

func (m *qrMatrix) setFunction(x, y int, dark bool) {
	m.dark[y][x] = dark
	m.function[y][x] = true
}

func (m *qrMatrix) drawFunctionPatterns() {
	size := m.size
	// timing patterns
	for i := 0; i < size; i++ {
		m.setFunction(6, i, i%2 == 0)
		m.setFunction(i, 6, i%2 == 0)
	}
	// finder patterns with separators
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				xx, yy := c[0]+dx, c[1]+dy
				if 0 <= xx && xx < size && 0 <= yy && yy < size {
					dist := max(abs(dx), abs(dy))
					m.setFunction(xx, yy, dist != 2 && dist != 4)
				}
			}
		}
	}
	// alignment patterns, skipping the three finder corners
	centers := qrAlignmentCenters[m.version-1]
	for i, cy := range centers {
		for j, cx := range centers {
			if (i == 0 && j == 0) || (i == 0 && j == len(centers)-1) || (i == len(centers)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					m.setFunction(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	// reserve format bits (drawn for real once the mask is chosen) and
	// version info for v >= 7
	m.drawFormatBits(0)
	if m.version >= 7 {
		m.drawVersionInfo()
	}
}

func qrGetBit(x, i int) bool { return (x>>i)&1 == 1 }

// drawFormatBits writes the 15-bit BCH format information for ECC level
// M (indicator bits 00) and the given mask, in both copies, plus the
// always-dark module.
func (m *qrMatrix) drawFormatBits(mask int) {
	data := mask // ECC M indicator is 00, so data = (00 << 3) | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412
	size := m.size
	for i := 0; i <= 5; i++ {
		m.setFunction(8, i, qrGetBit(bits, i))
	}
	m.setFunction(8, 7, qrGetBit(bits, 6))
	m.setFunction(8, 8, qrGetBit(bits, 7))
	m.setFunction(7, 8, qrGetBit(bits, 8))
	for i := 9; i < 15; i++ {
		m.setFunction(14-i, 8, qrGetBit(bits, i))
	}
	for i := 0; i < 8; i++ {
		m.setFunction(size-1-i, 8, qrGetBit(bits, i))
	}
	for i := 8; i < 15; i++ {
		m.setFunction(8, size-15+i, qrGetBit(bits, i))
	}
	m.setFunction(8, size-8, true) // dark module
}

func (m *qrMatrix) drawVersionInfo() {
	rem := m.version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1f25)
	}
	bits := m.version<<12 | rem
	for i := 0; i < 18; i++ {
		bit := qrGetBit(bits, i)
		m.setFunction(m.size-11+i%3, i/3, bit)
		m.setFunction(i/3, m.size-11+i%3, bit)
	}
}

// placeData fills non-function modules in the two-column zigzag from
// the bottom right, skipping the vertical timing column.
func (m *qrMatrix) placeData(bits []bool) {
	size := m.size
	i := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := (right+1)&2 == 0
				y := vert
				if upward {
					y = size - 1 - vert
				}
				if !m.function[y][x] {
					if i < len(bits) {
						m.dark[y][x] = bits[i]
						i++
					}
				}
			}
		}
	}
}

func qrMaskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	case 7:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
	return false
}

func (m *qrMatrix) applyMask(mask int) {
	for y := 0; y < m.size; y++ {
		for x := 0; x < m.size; x++ {
			if !m.function[y][x] && qrMaskBit(mask, x, y) {
				m.dark[y][x] = !m.dark[y][x]
			}
		}
	}
}

// penaltyScore is the standard four-rule mask evaluation. it only
// chooses among eight equally valid masks, so an approximation here
// could never produce an unscannable code — but this implements the
// rules as specified anyway.
func (m *qrMatrix) penaltyScore() int {
	size := m.size
	score := 0
	// rule 1: runs of >= 5 same-color modules in rows and columns
	runPenalty := func(line []bool) int {
		penalty, run := 0, 1
		for i := 1; i < len(line); i++ {
			if line[i] == line[i-1] {
				run++
			} else {
				if run >= 5 {
					penalty += 3 + run - 5
				}
				run = 1
			}
		}
		if run >= 5 {
			penalty += 3 + run - 5
		}
		return penalty
	}
	// rule 3: finder-like 1011101 with a 4-module light run on either
	// side (the 11-bit patterns 10111010000 / 00001011101)
	finderPenalty := func(line []bool) int {
		penalty := 0
		for i := 0; i+11 <= len(line); i++ {
			window := 0
			for j := 0; j < 11; j++ {
				window <<= 1
				if line[i+j] {
					window |= 1
				}
			}
			if window == 0b10111010000 || window == 0b00001011101 {
				penalty += 40
			}
		}
		return penalty
	}
	for y := 0; y < size; y++ {
		score += runPenalty(m.dark[y]) + finderPenalty(m.dark[y])
		col := make([]bool, size)
		for x := 0; x < size; x++ {
			col[x] = m.dark[x][y]
		}
		score += runPenalty(col) + finderPenalty(col)
	}
	// rule 2: 2x2 blocks of one color
	for y := 0; y+1 < size; y++ {
		for x := 0; x+1 < size; x++ {
			c := m.dark[y][x]
			if c == m.dark[y][x+1] && c == m.dark[y+1][x] && c == m.dark[y+1][x+1] {
				score += 3
			}
		}
	}
	// rule 4: deviation of the dark-module proportion from 50%
	dark := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if m.dark[y][x] {
				dark++
			}
		}
	}
	total := size * size
	k := (abs(dark*20-total*10) + total - 1) / total
	if k > 0 {
		score += (k - 1) * 10
	}
	return score
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// renderHalfBlock renders the code with a 4-module quiet zone, two
// module rows per text line. light modules are block glyphs (see the
// polarity note at the top of this file).
func (q *qrCode) renderHalfBlock() string {
	const quiet = 4
	dim := q.size + 2*quiet
	light := func(x, y int) bool {
		// true = light module (drawn), false = dark (background)
		if x < quiet || y < quiet || x >= quiet+q.size || y >= quiet+q.size {
			return true
		}
		return !q.dark[y-quiet][x-quiet]
	}
	var b strings.Builder
	for y := 0; y < dim; y += 2 {
		for x := 0; x < dim; x++ {
			top := light(x, y)
			bottom := y+1 < dim && light(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		if y+2 < dim {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// printQRCode encodes text and writes the half-block rendering.
func printQRCode(out io.Writer, text string) error {
	q, err := encodeQR(text)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, q.renderHalfBlock())
	return err
}
