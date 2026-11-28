package card

import "errors"

// tlv is one BER-TLV data object; constructed ones keep their children.
type tlv struct {
	tag      uint32
	value    []byte
	children []tlv
}

var errTLV = errors.New("card: malformed TLV")

func parseTLV(b []byte) ([]tlv, error) {
	var out []tlv
	for len(b) > 0 {
		if b[0] == 0x00 || b[0] == 0xFF { // padding between objects
			b = b[1:]
			continue
		}
		first := b[0]
		tag := uint32(first)
		i := 1
		if first&0x1F == 0x1F {
			for {
				if i >= len(b) || i > 3 {
					return nil, errTLV
				}
				tag = tag<<8 | uint32(b[i])
				i++
				if b[i-1]&0x80 == 0 {
					break
				}
			}
		}
		if i >= len(b) {
			return nil, errTLV
		}
		n := int(b[i])
		i++
		if n&0x80 != 0 {
			k := n & 0x7F
			if k == 0 || k > 3 || i+k > len(b) {
				return nil, errTLV
			}
			n = 0
			for j := 0; j < k; j++ {
				n = n<<8 | int(b[i+j])
			}
			i += k
		}
		if n > len(b)-i {
			return nil, errTLV
		}
		t := tlv{tag: tag, value: b[i : i+n]}
		if first&0x20 != 0 {
			kids, err := parseTLV(t.value)
			if err != nil {
				return nil, err
			}
			t.children = kids
		}
		out = append(out, t)
		b = b[i+n:]
	}
	return out, nil
}

// find searches objects and their descendants, depth first.
func find(objs []tlv, tag uint32) ([]byte, bool) {
	for _, o := range objs {
		if o.tag == tag {
			return o.value, true
		}
		if v, ok := find(o.children, tag); ok {
			return v, true
		}
	}
	return nil, false
}

func encodeLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

// encodeTLV builds one object; tag is one or two bytes.
func encodeTLV(tag uint16, value []byte) []byte {
	var out []byte
	if tag > 0xFF {
		out = append(out, byte(tag>>8))
	}
	out = append(out, byte(tag))
	out = append(out, encodeLen(len(value))...)
	return append(out, value...)
}
