package sconf

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"xmjl.nl/xfmt"
)

// ErrMapKey is returned when writing/describing a config file with map keys that
// cannot be represented.
var ErrMapKey = errors.New("invalid map key")

type writeError struct{ error }

func (e writeError) Unwrap() error {
	return e.error
}

type writer struct {
	out      *bufio.Writer
	wrote    int
	prefix   string
	keepZero bool // If set, we also write zero values.
	docs     bool // If set, we write comments.
}

func (w *writer) errorf(format string, args ...any) {
	panic(writeError{fmt.Errorf(format, args...)})
}

func (w *writer) write(s string) {
	n, err := w.out.WriteString(s)
	if err != nil {
		w.errorf("%w", err)
	}
	w.wrote += n
}

func (w *writer) flush() {
	err := w.out.Flush()
	if err != nil {
		w.errorf("%w", err)
	}
}

func (w *writer) indent() {
	w.prefix += "\t"
}

func (w *writer) unindent() {
	w.prefix = w.prefix[:len(w.prefix)-1]
}

func isOptional(sconfTag string) bool {
	return hasTagWord(sconfTag, "optional")
}

func isIgnore(sconfTag string) bool {
	return hasTagWord(sconfTag, "-") || hasTagWord(sconfTag, "ignore")
}

func hasTagWord(sconfTag, word string) bool {
	l := strings.Split(sconfTag, ",")
	for _, s := range l {
		if s == word {
			return true
		}
	}
	return false
}

func (w *writer) describeMap(v reflect.Value) {
	t := v.Type()
	if t.Key().Kind() != reflect.String {
		w.errorf("map key must be string")
	}
	keys := v.MapKeys()
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].String() < keys[j].String()
	})
	have := false
	for _, k := range keys {
		have = true
		w.write(w.prefix)
		kk := k.String()
		if err := checkMapKey(kk); err != nil {
			w.errorf("%w %q: %w", ErrMapKey, kk, err)
		}
		w.write(kk + ":")
		mv := v.MapIndex(k)
		if !w.keepZero && isEmptyMultiline(mv) {
			w.write(" nil\n")
			continue
		}
		w.describeValue(mv)
	}
	if have {
		return
	}
	w.write(w.prefix)
	w.write("x:")
	w.describeValue(reflect.Zero(t.Elem()))
}

func isEmptyMultiline(v reflect.Value) bool {
	t := v.Type()
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	switch t.Kind() {
	case reflect.Slice, reflect.Struct, reflect.Map:
	default:
		return false
	}

	for v.Kind() == reflect.Pointer {
		if v.IsValid() && !v.IsNil() {
			v = v.Elem()
		} else {
			return true
		}
	}

	switch v.Kind() {
	case reflect.Struct:
		return isEmptyStruct(v)
	}
	return v.Len() == 0
}

var errKeyEmpty = errors.New("key is empty")
var errKeyTab = errors.New("key starts with tab")
var errKeyNewline = errors.New("key contains newline")
var errKeyColon = errors.New("key contains colon")
var errKeyComment = errors.New("key starts with comment")

func checkMapKey(s string) error {
	if s == "" {
		return errKeyEmpty
	}
	if s[0] == '\t' {
		return errKeyTab
	}
	if strings.HasPrefix(strings.TrimSpace(s), "#") {
		return errKeyComment
	}
	for _, c := range s {
		if c == '\n' {
			return errKeyNewline
		} else if c == ':' {
			return errKeyColon
		}
	}
	return nil
}

// whether v is a zero value of a struct type with all fields optional or
// ignored, causing it to write nothing when using Write.
func isEmptyStruct(v reflect.Value) bool {
	t := v.Type()
	n := t.NumField()
	for i := 0; i < n; i++ {
		ft := t.Field(i)
		tag := ft.Tag.Get("sconf")
		if !ft.IsExported() || isIgnore(tag) {
			continue
		}
		if !isOptional(tag) {
			return false
		}
		if !isZeroIgnored(v.Field(i)) {
			return false
		}
	}
	return true
}

// whether v is zero, taking ignored values into account.
func isZeroIgnored(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Slice, reflect.Map:
		return v.Len() == 0
	case reflect.Pointer:
		return v.IsZero() || isZeroIgnored(v.Elem())
	case reflect.Struct:
		t := v.Type()
		n := t.NumField()
		for i := 0; i < n; i++ {
			ft := t.Field(i)
			tag := ft.Tag.Get("sconf")
			if !ft.IsExported() || isIgnore(tag) {
				continue
			}
			if !isZeroIgnored(v.Field(i)) {
				return false
			}
		}
		return true
	default:
		return v.IsZero()
	}
}

func (w *writer) describeStruct(v reflect.Value) {
	t := v.Type()
	n := t.NumField()
	for i := 0; i < n; i++ {
		f := t.Field(i)
		fv := v.Field(i)
		if !f.IsExported() || isIgnore(f.Tag.Get("sconf")) {
			continue
		}
		if !w.keepZero && isOptional(f.Tag.Get("sconf")) && isZeroIgnored(fv) {
			continue
		}
		if w.docs {
			doc := f.Tag.Get("sconf-doc")
			optional := isOptional(f.Tag.Get("sconf"))
			if doc != "" || optional {
				s := "\n"
				if w.wrote == 0 {
					// No empty line at start of file.
					s = ""
				}
				// Treat two blank lines as section separator: the comments are not joined with
				// lines with just "#", but instead with empty lines. To allow a hack where the
				// first field of a config struct gives some context about the file.
				sections := strings.Split(doc, "\n\n\n")
				for si, section := range sections {
					if si > 0 {
						s += "\n\n\n"
					}
					for i, line := range strings.Split(section, "\n") {
						if i > 0 {
							s += "\n"
						}
						s += w.prefix + "#"
						if line != "" {
							s += " " + line
						}
					}
				}
				if optional {
					opt := "(optional)"
					if !strings.HasSuffix(doc, " ") {
						s += " "
					}
					s += opt
				}
				s += "\n"
				b := &strings.Builder{}
				err := xfmt.Format(b, strings.NewReader(s), xfmt.Config{MaxWidth: 80})
				if err != nil {
					w.errorf("writing comment: %w", err)
				}
				w.write(b.String())
			}
		}
		w.write(w.prefix)
		w.write(f.Name + ":")
		w.describeValue(fv)
	}
}

func (w *writer) describeValue(v reflect.Value) {
	t := v.Type()
	i := v.Interface()

	if t == durationType {
		w.write(fmt.Sprintf(" %s\n", i))
		return
	}

	switch t.Kind() {
	default:
		w.errorf("unsupported value %v", t.Kind())
		return

	case reflect.Bool:
		w.write(fmt.Sprintf(" %v\n", i))

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		w.write(fmt.Sprintf(" %d\n", i))

	case reflect.Float32, reflect.Float64:
		w.write(fmt.Sprintf(" %f\n", i))

	case reflect.String:
		if strings.Contains(v.String(), "\n") {
			w.errorf("unsupported multiline string")
		}
		w.write(fmt.Sprintf(" %s\n", i))

	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			w.write(" ")
			w.write(base64.StdEncoding.EncodeToString(v.Bytes()))
			w.write("\n")
		} else if !w.keepZero && v.Len() == 0 {
			w.write(" nil\n")
		} else {
			w.write("\n")
			w.indent()
			w.describeSlice(v)
			w.unindent()
		}

	case reflect.Pointer:
		var pv reflect.Value
		if v.IsNil() {
			pv = reflect.New(t.Elem()).Elem()
		} else {
			pv = v.Elem()
		}
		w.describeValue(pv)

	case reflect.Struct:
		if !w.keepZero && isEmptyStruct(v) {
			w.write(" nil\n")
		} else {
			w.write("\n")
			w.indent()
			w.describeStruct(v)
			w.unindent()
		}

	case reflect.Map:
		if !w.keepZero && v.Len() == 0 {
			w.write(" nil\n")
		} else {
			w.write("\n")
			w.indent()
			w.describeMap(v)
			w.unindent()
		}
	}
}

func (w *writer) describeSlice(v reflect.Value) {
	describeElem := func(vv reflect.Value) {
		w.write(w.prefix)
		w.write("-")
		w.describeValue(vv)
	}

	n := v.Len()
	if n == 0 {
		describeElem(reflect.New(v.Type().Elem()))
		return
	}

	for i := 0; i < n; i++ {
		describeElem(v.Index(i))
	}
}
