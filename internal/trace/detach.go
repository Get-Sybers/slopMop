package trace

import (
	"reflect"
	"strings"
)

// detach gives a reading strings of its own. What is read from a text is
// often a part of it, and a part keeps the whole text in memory: a reading
// outlives its text, so each string it holds is copied.
func (r *Reading) detach() {
	own(reflect.ValueOf(&r.Step).Elem())
	own(reflect.ValueOf(&r.writes).Elem())
	for i := range r.codes {
		c := &r.codes[i]
		own(reflect.ValueOf(&c.code).Elem())
		own(reflect.ValueOf(&c.tools).Elem())
		own(reflect.ValueOf(&c.writes).Elem())
		own(reflect.ValueOf(&c.pages).Elem())
	}
}

// own copies every string a value holds in a field that is exported. A
// slice and a map are made anew, since a table may hold the one a value
// has; a field that is not exported is left, as none holds a part of a text.
func own(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(strings.Clone(v.String()))
		}
	case reflect.Slice:
		if v.Len() == 0 || !v.CanSet() {
			return
		}
		fresh := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(fresh, v)
		for i := range fresh.Len() {
			own(fresh.Index(i))
		}
		v.Set(fresh)
	case reflect.Array:
		for i := range v.Len() {
			own(v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				own(f)
			}
		}
	case reflect.Map:
		if v.Len() == 0 || !v.CanSet() {
			return
		}
		fresh := reflect.MakeMapWithSize(v.Type(), v.Len())
		for it := v.MapRange(); it.Next(); {
			key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
			key.Set(it.Key())
			value.Set(it.Value())
			own(key)
			own(value)
			fresh.SetMapIndex(key, value)
		}
		v.Set(fresh)
	}
}
