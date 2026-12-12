package datakeys

import (
	"errors"
	"strings"
)

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(v []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, b := range v {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(b)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(h string) []byte {
	var out []byte
	for _, c := range h {
		out = append(out, byte(c)>>5)
	}
	out = append(out, 0)
	for _, c := range h {
		out = append(out, byte(c)&31)
	}
	return out
}

// Bech32Decode decodes a Bech32 (BIP 173) string without the 90-character
// limit, which age's post-quantum recipients exceed (about 2,000 characters).
func Bech32Decode(s string) (hrp string, data []byte, err error) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return "", nil, errors.New("bech32: mixed case")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return "", nil, errors.New("bech32: no separator or too short")
	}
	hrp = s[:pos]
	var vals []byte
	for _, c := range s[pos+1:] {
		i := strings.IndexRune(charset, c)
		if i < 0 {
			return "", nil, errors.New("bech32: invalid character")
		}
		vals = append(vals, byte(i))
	}
	if polymod(append(hrpExpand(hrp), vals...)) != 1 {
		return "", nil, errors.New("bech32: checksum")
	}
	return hrp, convertBits(vals[:len(vals)-6], 5, 8, false), nil
}

// Bech32Encode is the inverse (used to build test recipients).
func Bech32Encode(hrp string, data []byte) string {
	vals := convertBits(data, 8, 5, true)
	pm := polymod(append(append(hrpExpand(hrp), vals...), 0, 0, 0, 0, 0, 0)) ^ 1
	for i := 0; i < 6; i++ {
		vals = append(vals, byte(pm>>uint(5*(5-i)))&31)
	}
	var b strings.Builder
	b.WriteString(hrp + "1")
	for _, v := range vals {
		b.WriteByte(charset[v])
	}
	return b.String()
}

func convertBits(in []byte, from, to uint, pad bool) []byte {
	var acc, bits uint
	var out []byte
	max := uint(1)<<to - 1
	for _, v := range in {
		acc = acc<<from | uint(v)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&max))
		}
	}
	if pad && bits > 0 {
		out = append(out, byte(acc<<(to-bits)&max))
	}
	return out
}
