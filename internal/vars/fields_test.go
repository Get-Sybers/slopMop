package vars

import (
	"slices"
	"strings"
	"testing"
)

// A script of PHP reads a field of the query by its name through $_GET and
// $_REQUEST; what it reads of the body, of a cookie or by a computed name is
// no field of a query.
func TestFieldsRead(t *testing.T) {
	fields, err := LoadFields()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, text string
		want       []string
	}{
		{"none", "<?php echo 1;\n", nil},
		{"a quoted name", `$id = $_GET['id'];`, []string{"id"}},
		{"double quotes and spaces", `$v = $_REQUEST [ "view" ] ;`, []string{"view"}},
		{"a name with no quotes, as in a string", "echo \"page $_GET[page]\";", []string{"page"}},
		{"the form in braces", "echo \"${_GET['n']}\";", []string{"n"}},
		{"each once, in the order of the text", `f($_GET['b'], $_GET['a'], $_REQUEST['b']);`, []string{"b", "a"}},
		{"the body and a cookie", `f($_POST['token'], $_COOKIE['sid'], $_FILES['f']);`, nil},
		{"a computed name", `f($_GET[$key], $_GET[]);`, nil},
		{"another variable of that name", `$my_GET['x'] = 1; $_GETS['y'] = 2;`, nil},
	} {
		if got := fields.Read(tt.text); !slices.Equal(got, tt.want) {
			t.Errorf("%s: Read(%q) = %q, want %q", tt.name, tt.text, got, tt.want)
		}
	}
	var many strings.Builder
	for i := range maxFields + 5 {
		many.WriteString("$_GET['f" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "'];\n")
	}
	if got := fields.Read(many.String()); len(got) != maxFields {
		t.Errorf("a text that reads %d fields names %d, want %d", maxFields+5, len(got), maxFields)
	}
	if got := (Fields{}).Read(`$_GET['id']`); got != nil {
		t.Errorf("a table with no pattern reads %q", got)
	}
}

func TestDecodeFieldsRejects(t *testing.T) {
	const ok = `{"fields": [{"name": "A", "pattern": "a\\[(?P<name>\\w+)\\]"}]}`
	if _, err := decodeFields([]byte(ok)); err != nil {
		t.Fatalf("a table with one field: %v", err)
	}
	for name, tt := range map[string][2]string{
		"not json":           {`{`, "fields.json"},
		"an unknown key":     {`{"fields": [], "more": 1}`, "unknown field"},
		"trailing data":      {ok + `{}`, "trailing data"},
		"no fields":          {`{"fields": []}`, "no fields"},
		"an empty name":      {`{"fields": [{"name": "", "pattern": "(?P<name>a)"}]}`, "empty or used twice"},
		"a name used twice":  {`{"fields": [{"name": "A", "pattern": "(?P<name>a)"}, {"name": "A", "pattern": "(?P<name>b)"}]}`, "empty or used twice"},
		"a bad pattern":      {`{"fields": [{"name": "A", "pattern": "("}]}`, "fields.json: A"},
		"no group":           {`{"fields": [{"name": "A", "pattern": "a"}]}`, "needs the group name"},
		"a group not named":  {`{"fields": [{"name": "A", "pattern": "(a)"}]}`, "needs the group name"},
		"a second group":     {`{"fields": [{"name": "A", "pattern": "(?P<name>a)(b)"}]}`, "needs the group name"},
		"another group name": {`{"fields": [{"name": "A", "pattern": "(?P<field>a)"}]}`, "needs the group name"},
	} {
		if _, err := decodeFields([]byte(tt[0])); err == nil || !strings.Contains(err.Error(), tt[1]) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tt[1])
		}
	}
}
