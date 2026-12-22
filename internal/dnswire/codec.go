package dnswire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Standard RFC 1035 / RFC 3596 DNS record types and classes.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28

	ClassIN uint16 = 1

	RcodeNoError  uint8 = 0
	RcodeFormErr  uint8 = 1
	RcodeServFail uint8 = 2
	RcodeNXDomain uint8 = 3
	RcodeNotImp   uint8 = 4
	RcodeRefused  uint8 = 5
)

// Header models the 12-byte RFC 1035 Section 4.1.1 DNS message header.
type Header struct {
	ID      uint16 `json:"id"`
	QR      bool   `json:"qr"`
	Opcode  uint8  `json:"opcode"`
	AA      bool   `json:"aa"`
	TC      bool   `json:"tc"`
	RD      bool   `json:"rd"`
	RA      bool   `json:"ra"`
	Rcode   uint8  `json:"rcode"`
	QDCount uint16 `json:"qd_count"`
	ANCount uint16 `json:"an_count"`
	NSCount uint16 `json:"ns_count"`
	ARCount uint16 `json:"ar_count"`
}

// Question represents a single DNS query entry.
type Question struct {
	Name  string `json:"name"`
	Type  uint16 `json:"type"`
	Class uint16 `json:"class"`
}

// ResourceRecord represents a decoded or constructible DNS resource record.
type ResourceRecord struct {
	Name       string `json:"name"`
	Type       uint16 `json:"type"`
	Class      uint16 `json:"class"`
	TTL        uint32 `json:"ttl"`
	IP         net.IP `json:"ip,omitempty"`
	Target     string `json:"target,omitempty"`
	Preference uint16 `json:"preference,omitempty"`
	Txt        string `json:"txt,omitempty"`
	RawRData   []byte `json:"-"`
}

// DisplayValue returns a human-readable representation of the record's RDATA.
func (rr ResourceRecord) DisplayValue() string {
	switch rr.Type {
	case TypeA, TypeAAAA:
		if rr.IP != nil {
			return rr.IP.String()
		}
	case TypeNS, TypeCNAME, TypePTR:
		return rr.Target
	case TypeMX:
		return fmt.Sprintf("%d %s", rr.Preference, rr.Target)
	case TypeTXT:
		return fmt.Sprintf("%q", rr.Txt)
	}
	return fmt.Sprintf("(%d bytes)", len(rr.RawRData))
}

// Message models a complete RFC 1035 DNS packet across all four sections.
type Message struct {
	Header      Header           `json:"header"`
	Questions   []Question       `json:"questions"`
	Answers     []ResourceRecord `json:"answers"`
	Authorities []ResourceRecord `json:"authorities"`
	Additionals []ResourceRecord `json:"additionals"`
}

// TypeToString maps numeric DNS QTYPE codes to canonical mnemonics.
func TypeToString(qtype uint16) string {
	switch qtype {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

// ParseType converts a DNS record mnemonic ("A", "AAAA", "MX", "NS", "CNAME", "TXT", "PTR") to uint16.
func ParseType(s string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "A":
		return TypeA, nil
	case "NS":
		return TypeNS, nil
	case "CNAME":
		return TypeCNAME, nil
	case "SOA":
		return TypeSOA, nil
	case "PTR":
		return TypePTR, nil
	case "MX":
		return TypeMX, nil
	case "TXT":
		return TypeTXT, nil
	case "AAAA":
		return TypeAAAA, nil
	default:
		return 0, errors.New("unsupported DNS record type: " + s)
	}
}

// NormalizeName lowercases and trims trailing dots from a domain name.
func NormalizeName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".")
	return n
}

// Marshal serializes a DNS Message into RFC 1035 wire format with label pointer compression.
func (m Message) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	offsets := make(map[string]uint16)

	var flags uint16
	if m.Header.QR {
		flags |= 1 << 15
	}
	flags |= (uint16(m.Header.Opcode) & 0x0f) << 11
	if m.Header.AA {
		flags |= 1 << 10
	}
	if m.Header.TC {
		flags |= 1 << 9
	}
	if m.Header.RD {
		flags |= 1 << 8
	}
	if m.Header.RA {
		flags |= 1 << 7
	}
	flags |= uint16(m.Header.Rcode) & 0x0f

	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], m.Header.ID)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(m.Authorities)))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(m.Additionals)))
	buf.Write(hdr)

	for _, q := range m.Questions {
		if err := writeDomainName(&buf, q.Name, offsets); err != nil {
			return nil, err
		}
		qTail := make([]byte, 4)
		qClass := q.Class
		if qClass == 0 {
			qClass = ClassIN
		}
		binary.BigEndian.PutUint16(qTail[0:2], q.Type)
		binary.BigEndian.PutUint16(qTail[2:4], qClass)
		buf.Write(qTail)
	}

	allSections := [][]ResourceRecord{m.Answers, m.Authorities, m.Additionals}
	for _, sec := range allSections {
		for _, rr := range sec {
			if err := writeResourceRecord(&buf, rr, offsets); err != nil {
				return nil, err
			}
		}
	}

	return buf.Bytes(), nil
}

func writeResourceRecord(buf *bytes.Buffer, rr ResourceRecord, offsets map[string]uint16) error {
	if err := writeDomainName(buf, rr.Name, offsets); err != nil {
		return err
	}
	rrClass := rr.Class
	if rrClass == 0 {
		rrClass = ClassIN
	}

	meta := make([]byte, 10)
	binary.BigEndian.PutUint16(meta[0:2], rr.Type)
	binary.BigEndian.PutUint16(meta[2:4], rrClass)
	binary.BigEndian.PutUint32(meta[4:8], rr.TTL)

	// Reserve 10-byte meta header and compute RDATA directly into buf so inner domain names can participate in compression!
	metaPos := buf.Len()
	buf.Write(meta)
	rdataStart := buf.Len()

	switch rr.Type {
	case TypeA:
		ip4 := rr.IP.To4()
		if ip4 == nil {
			return errors.New("TypeA record requires valid IPv4 address")
		}
		buf.Write(ip4)
	case TypeAAAA:
		ip16 := rr.IP.To16()
		if ip16 == nil || rr.IP.To4() != nil {
			return errors.New("TypeAAAA record requires valid 16-byte IPv6 address")
		}
		buf.Write(ip16)
	case TypeNS, TypeCNAME, TypePTR:
		if err := writeDomainName(buf, rr.Target, offsets); err != nil {
			return err
		}
	case TypeMX:
		pref := make([]byte, 2)
		binary.BigEndian.PutUint16(pref, rr.Preference)
		buf.Write(pref)
		if err := writeDomainName(buf, rr.Target, offsets); err != nil {
			return err
		}
	case TypeTXT:
		txtBytes := []byte(rr.Txt)
		if len(txtBytes) > 255 {
			txtBytes = txtBytes[:255]
		}
		buf.WriteByte(byte(len(txtBytes)))
		buf.Write(txtBytes)
	default:
		buf.Write(rr.RawRData)
	}

	rdLen := buf.Len() - rdataStart
	raw := buf.Bytes()
	binary.BigEndian.PutUint16(raw[metaPos+8 : metaPos+10], uint16(rdLen))
	return nil
}

func writeDomainName(buf *bytes.Buffer, name string, offsets map[string]uint16) error {
	norm := NormalizeName(name)
	if norm == "" {
		buf.WriteByte(0)
		return nil
	}
	labels := strings.Split(norm, ".")
	for i := 0; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		if ptr, ok := offsets[suffix]; ok && ptr < 0x3fff {
			pBytes := make([]byte, 2)
			binary.BigEndian.PutUint16(pBytes, 0xc000|ptr)
			buf.Write(pBytes)
			return nil
		}
		if buf.Len() < 0x3fff {
			offsets[suffix] = uint16(buf.Len())
		}
		lbl := labels[i]
		if len(lbl) == 0 || len(lbl) > 63 {
			return errors.New("invalid DNS label length in " + name)
		}
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)
	return nil
}

// Parse decodes a binary RFC 1035 DNS wire packet, guarding against malformed compression pointer loops.
func Parse(packet []byte) (Message, error) {
	if len(packet) < 12 {
		return Message{}, errors.New("dns packet shorter than 12-byte header")
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	hdr := Header{
		ID:      binary.BigEndian.Uint16(packet[0:2]),
		QR:      (flags & (1 << 15)) != 0,
		Opcode:  uint8((flags >> 11) & 0x0f),
		AA:      (flags & (1 << 10)) != 0,
		TC:      (flags & (1 << 9)) != 0,
		RD:      (flags & (1 << 8)) != 0,
		RA:      (flags & (1 << 7)) != 0,
		Rcode:   uint8(flags & 0x0f),
		QDCount: binary.BigEndian.Uint16(packet[4:6]),
		ANCount: binary.BigEndian.Uint16(packet[6:8]),
		NSCount: binary.BigEndian.Uint16(packet[8:10]),
		ARCount: binary.BigEndian.Uint16(packet[10:12]),
	}

	msg := Message{
		Header:    hdr,
		Questions: make([]Question, 0, hdr.QDCount),
	}

	off := 12
	for i := uint16(0); i < hdr.QDCount; i++ {
		qName, nextOff, err := readDomainName(packet, off)
		if err != nil {
			return Message{}, err
		}
		if nextOff+4 > len(packet) {
			return Message{}, errors.New("truncated question section")
		}
		msg.Questions = append(msg.Questions, Question{
			Name:  qName,
			Type:  binary.BigEndian.Uint16(packet[nextOff : nextOff+2]),
			Class: binary.BigEndian.Uint16(packet[nextOff+2 : nextOff+4]),
		})
		off = nextOff + 4
	}

	var err error
	msg.Answers, off, err = readSection(packet, off, hdr.ANCount)
	if err != nil {
		return Message{}, err
	}
	msg.Authorities, off, err = readSection(packet, off, hdr.NSCount)
	if err != nil {
		return Message{}, err
	}
	msg.Additionals, _, err = readSection(packet, off, hdr.ARCount)
	if err != nil {
		return Message{}, err
	}

	return msg, nil
}

func readSection(packet []byte, off int, count uint16) ([]ResourceRecord, int, error) {
	if count == 0 {
		return nil, off, nil
	}
	out := make([]ResourceRecord, 0, count)
	for i := uint16(0); i < count; i++ {
		name, nextOff, err := readDomainName(packet, off)
		if err != nil {
			return nil, off, err
		}
		if nextOff+10 > len(packet) {
			return nil, off, errors.New("truncated resource record header")
		}
		rrType := binary.BigEndian.Uint16(packet[nextOff : nextOff+2])
		rrClass := binary.BigEndian.Uint16(packet[nextOff+2 : nextOff+4])
		ttl := binary.BigEndian.Uint32(packet[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(packet[nextOff+8 : nextOff+10]))
		rdataStart := nextOff + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(packet) {
			return nil, off, errors.New("truncated resource record RDATA")
		}

		rr := ResourceRecord{
			Name:     name,
			Type:     rrType,
			Class:    rrClass,
			TTL:      ttl,
			RawRData: append([]byte(nil), packet[rdataStart:rdataEnd]...),
		}

		switch rrType {
		case TypeA:
			if rdLen != 4 {
				return nil, off, errors.New("invalid TypeA RDLENGTH")
			}
			rr.IP = net.IPv4(packet[rdataStart], packet[rdataStart+1], packet[rdataStart+2], packet[rdataStart+3])
		case TypeAAAA:
			if rdLen != 16 {
				return nil, off, errors.New("invalid TypeAAAA RDLENGTH")
			}
			rr.IP = net.IP(append([]byte(nil), packet[rdataStart:rdataEnd]...))
		case TypeNS, TypeCNAME, TypePTR:
			target, _, tErr := readDomainName(packet, rdataStart)
			if tErr != nil {
				return nil, off, tErr
			}
			rr.Target = target
		case TypeMX:
			if rdLen < 3 {
				return nil, off, errors.New("invalid TypeMX RDLENGTH")
			}
			rr.Preference = binary.BigEndian.Uint16(packet[rdataStart : rdataStart+2])
			target, _, tErr := readDomainName(packet, rdataStart+2)
			if tErr != nil {
				return nil, off, tErr
			}
			rr.Target = target
		case TypeTXT:
			if rdLen > 0 {
				txtLen := int(packet[rdataStart])
				if 1+txtLen <= rdLen {
					rr.Txt = string(packet[rdataStart+1 : rdataStart+1+txtLen])
				}
			}
		}

		out = append(out, rr)
		off = rdataEnd
	}
	return out, off, nil
}

func readDomainName(packet []byte, start int) (string, int, error) {
	if start < 0 || start >= len(packet) {
		return "", start, errors.New("domain name offset out of bounds")
	}
	var labels []string
	cur := start
	endPos := -1
	jumps := 0

	for {
		if cur >= len(packet) {
			return "", start, errors.New("unexpected EOF in domain name")
		}
		b := packet[cur]
		if b == 0 {
			if endPos == -1 {
				endPos = cur + 1
			}
			break
		}

		// RFC 1035 Section 4.1.4 pointer compression: top two bits 11 (0xC0)
		if (b & 0xc0) == 0xc0 {
			if cur+1 >= len(packet) {
				return "", start, errors.New("truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(packet[cur : cur+2]) & 0x3fff)
			if ptr >= len(packet) || ptr == cur {
				return "", start, errors.New("invalid compression pointer target")
			}
			if endPos == -1 {
				endPos = cur + 2
			}
			cur = ptr
			jumps++
			if jumps > 32 {
				return "", start, errors.New("compression pointer loop detected")
			}
			continue
		}

		if (b & 0xc0) != 0 {
			return "", start, errors.New("unsupported extended label bits")
		}

		lblLen := int(b)
		cur++
		if cur+lblLen > len(packet) {
			return "", start, errors.New("truncated label payload")
		}
		labels = append(labels, strings.ToLower(string(packet[cur : cur+lblLen])))
		cur += lblLen
		if len(labels) > 128 {
			return "", start, errors.New("excessive domain label count")
		}
	}

	return strings.Join(labels, "."), endPos, nil
}
