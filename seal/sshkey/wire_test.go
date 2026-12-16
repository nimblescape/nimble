package sshkey

import (
	"bytes"
	"testing"
)

func TestReader(t *testing.T) {
	b := AppendString([]byte{7, 0, 0, 0, 2}, []byte("abc"))
	b = append(b, 0, 0, 0, 0, 0, 0, 1, 0)
	r := NewReader(b)
	if v := r.Byte(); v != 7 {
		t.Fatalf("Byte %d", v)
	}
	if v := r.Uint32(); v != 2 {
		t.Fatalf("Uint32 %d", v)
	}
	if v := r.String(); !bytes.Equal(v, []byte("abc")) {
		t.Fatalf("String %q", v)
	}
	if r.Len() != 8 || r.Done() {
		t.Fatalf("Len %d, Done %v", r.Len(), r.Done())
	}
	if v := r.Uint64(); v != 256 {
		t.Fatalf("Uint64 %d", v)
	}
	if !r.Done() || r.Err() != nil {
		t.Fatalf("Done %v, %v", r.Done(), r.Err())
	}
}

func TestReaderShort(t *testing.T) {
	for name, read := range map[string]func(*Reader){
		"Byte":   func(r *Reader) { r.Byte() },
		"Uint32": func(r *Reader) { r.Uint32() },
		"Uint64": func(r *Reader) { r.Uint64() },
		"String": func(r *Reader) { r.String() },
	} {
		r := NewReader(nil)
		read(r)
		if r.Err() == nil || r.Done() {
			t.Errorf("%s of no data: %v", name, r.Err())
		}
	}
	// a length past the end, and the first error sticks
	r := NewReader([]byte{0, 0, 0, 9, 'a'})
	if s := r.String(); s != nil || r.Err() == nil {
		t.Fatalf("String past the end: %q, %v", s, r.Err())
	}
	r = NewReader([]byte{0, 0, 0, 9, 'a', 1})
	r.String()
	if v := r.Byte(); v != 0 || r.Err() == nil {
		t.Fatalf("a read after an error: %d, %v", v, r.Err())
	}
}
