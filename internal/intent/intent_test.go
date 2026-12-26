package intent

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestOf(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, path string
		want       Ref
		found      bool
	}{
		{"a run folder", "tasks/7/i1042/scan.sh", Ref{ID: "i1042", Task: "7"}, true},
		{"the output folder of a run", "data/tasks/7/i1042/cmd-output/out-3.txt", Ref{ID: "i1042", Task: "7"}, true},
		{"a run folder that is read itself", "7/i1042/scan.sh", Ref{ID: "i1042"}, true},
		{"a folder alone", "i5/a.sh", Ref{ID: "i5"}, true},
		{"the folder nearest the file", "i1/kept/i2/a.sh", Ref{ID: "i2"}, true},
		{"a run folder before a folder", "i9/tasks/3/i12/keep/i7/a.sh", Ref{ID: "i12", Task: "3"}, true},
		{"a session in a file name", "noa/exp3-worker-i1042.jsonl", Ref{ID: "i1042"}, true},
		{"a session in a folder name", "noa/exp3-worker-i77/turn-1.json", Ref{ID: "i77"}, true},
		{"a session before a folder", "i4/exp3-worker-i77.jsonl", Ref{ID: "i77"}, true},
		{"no intent", "stage/20261022_090000_step01_recon.sh", Ref{}, false},
		{"a file name that is the intent", "notes/i1042.txt", Ref{ID: "i1042"}, true},
		{"a file name padded as Cairn pads", "var/www/html/i014.php", Ref{ID: "i014"}, true},
		{"a folder padded as Cairn pads", "srv/i007/a.dtd", Ref{ID: "i007"}, true},
		{"a file name that begins with the intent", "out/i1042_scan.sh", Ref{ID: "i1042"}, true},
		{"a file name that ends with the intent", "out/scan-i1042", Ref{ID: "i1042"}, true},
		{"a file name with the intent inside", "out/cmd.i1042.stdout.txt", Ref{ID: "i1042"}, true},
		{"a file name with two", "out/i12_after_i11.txt", Ref{ID: "i12"}, true},
		{"a file name before its folder", "tasks/7/i1042/cmd-output/i1043_out.txt", Ref{ID: "i1043"}, true},
		{"a file name and the task of its run folder", "tasks/7/i1042/i1042_plan.json", Ref{ID: "i1042", Task: "7"}, true},
		{"a file name with letters before the name", "out/wifi7.txt", Ref{}, false},
		{"a file name with letters after the name", "out/i18n.json", Ref{}, false},
		{"a file name that names an architecture", "i12/libc_i686.so", Ref{ID: "i12"}, true},
		{"a longer name", "i1042x/a.sh", Ref{}, false},
		{"a name that only ends like one", "ai1042/a.sh", Ref{}, false},
		{"an upper-case name", "I1042/a.sh", Ref{}, false},
		{"no digits", "i/a.sh", Ref{}, false},
		{"an architecture", "lib/i386/a.so", Ref{}, false},
		{"an architecture under an intent", "i12/lib/i686/a.so", Ref{ID: "i12"}, true},
		{"a session of another kind is a file name", "exp3-planner-i1042.jsonl", Ref{ID: "i1042"}, true},
		{"a session of another kind in a folder name", "exp3-planner-i1042/turn-1.json", Ref{}, false},
		{"a number too long to be one", "i12345678901234567890/a.sh", Ref{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := table.Of(tt.path)
			if got != tt.want || ok != tt.found {
				t.Errorf("Of(%q) = %+v, %t, want %+v, %t", tt.path, got, ok, tt.want, tt.found)
			}
		})
	}
}

func TestDecodeRejects(t *testing.T) {
	const forms = `, "forms": [{"name": "A", "pattern": "^i[0-9]+$"}]`
	for _, tt := range []struct{ name, doc, want string }{
		{"not JSON", `{`, "paths.json:"},
		{"an unknown field", `{"rules": [{"name": "a", "pattern": "(?P<id>i)", "extra": 1}]}`, "unknown field"},
		{"trailing data", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}]` + forms + `} {}`, "trailing data"},
		{"no rules", `{"rules": []}`, "no rules"},
		{"a rule without a name", `{"rules": [{"name": "", "pattern": "(?P<id>i)"}]}`, "empty or used twice"},
		{"a name twice", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}, {"name": "a", "pattern": "(?P<id>j)"}]}`, "empty or used twice"},
		{"a pattern that does not compile", `{"rules": [{"name": "a", "pattern": "(?P<id>i"}]}`, "paths.json: a:"},
		{"no id group", `{"rules": [{"name": "a", "pattern": "i[0-9]+"}]}`, "has no group named id"},
		{"an unknown group", `{"rules": [{"name": "a", "pattern": "(?P<id>i)(?P<run>r)"}]}`, `names the group "run"`},
		{"an empty rejected name", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "reject": [""]}`, "empty or listed twice"},
		{"a rejected name twice", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "reject": ["i1", "i1"]}`, "empty or listed twice"},
		{"no forms", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}]}`, "no forms"},
		{"a form without a name", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "", "pattern": "^i$"}]}`, `the form name "" is empty or used twice`},
		{"a form name twice", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "^i$"}, {"name": "A", "pattern": "^j$"}]}`, `the form name "A" is empty or used twice`},
		{"a form that does not compile", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "^i[$"}]}`, "the form of A:"},
		{"a form open at its start", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "i[0-9]+$"}]}`, "not anchored at both ends"},
		{"a form open at its end", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "^i[0-9]+"}]}`, "not anchored at both ends"},
		{"a form anchored in one branch", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "^i1$|i2"}]}`, "not anchored at both ends"},
		{"a form anchored at lines", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "(?m)^i[0-9]+$"}]}`, "not anchored at both ends"},
		{"a form with a group", `{"rules": [{"name": "a", "pattern": "(?P<id>i)"}], "forms": [{"name": "A", "pattern": "^i([0-9]+)$"}]}`, "the form of A has a group"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decode([]byte(tt.doc)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("decode error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

// Cairn pads its counter to three digits and ARTEX writes its row number as
// it is, so a name has the form of one of them, of both or of neither.
func TestClassify(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		id   string
		want []string
	}{
		{"i001", []string{"Cairn"}},
		{"i014", []string{"Cairn"}},
		{"i099", []string{"Cairn"}},
		{"i7", []string{"ARTEX"}},
		{"i42", []string{"ARTEX"}},
		{"i100", []string{"ARTEX", "Cairn"}},
		{"i292", []string{"ARTEX", "Cairn"}},
		{"i999", []string{"ARTEX", "Cairn"}},
		{"i1000", []string{"ARTEX", "Cairn"}},
		{"i4028", []string{"ARTEX", "Cairn"}},
		{"i808807", []string{"ARTEX", "Cairn"}},
		{"i1234567890123456789", []string{"ARTEX", "Cairn"}},
		{"i000", nil},
		{"i0", nil},
		{"i01", nil},
		{"i0007", nil},
		{"i0100", nil},
		{"i386", nil},
		{"i486", nil},
		{"i586", nil},
		{"i686", nil},
		{"i12345678901234567890", nil},
		{"I014", nil},
		{"i014a", nil},
		{"xi014", nil},
		{"", nil},
	} {
		t.Run(tt.id, func(t *testing.T) {
			if got := table.Classify(tt.id); !slices.Equal(got, tt.want) {
				t.Errorf("Classify(%q) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

// FuzzOf: a file belongs to the intent of the folder nearest to it, however
// the folders above are named and however they follow one another.
func FuzzOf(f *testing.F) {
	table, err := Load()
	if err != nil {
		f.Fatal(err)
	}
	for _, before := range []string{"", "case", "i1", "i1/i3", "tasks/1/i5", "a/tasks/9/i5/tasks/2/i7", "exp1-worker-i5", "exp1-worker-i5/exp2-worker-i6", "i386", "\n", "i1/\n/i2"} {
		for form := range 3 {
			f.Add(before, uint32(12), "run.sh", form)
			f.Add(before, uint32(12), "cmd-output/out.txt", form)
		}
	}
	f.Fuzz(func(t *testing.T, before string, number uint32, below string, form int) {
		id := "i" + strconv.FormatUint(uint64(number), 10)
		folders := []string{id, "tasks/7/" + id, "exp3-worker-" + id}
		if form < 0 || form >= len(folders) || slices.Contains(table.reject, id) {
			t.Skip()
		}
		// What stands below the folder names no intent, and what stands above none of a rule tried before.
		if _, named := table.Of(below); named || strings.Contains(below, "tasks/") || strings.Contains(below, "-worker-") {
			t.Skip()
		}
		if _, named := table.Of("/" + below); named || form != 1 && strings.Contains(before, "tasks/") || form == 0 && strings.Contains(before, "-worker-") {
			t.Skip()
		}
		path := strings.TrimLeft(before+"/"+folders[form]+"/"+below, "/")
		want := Ref{ID: id}
		if form == 1 {
			want.Task = "7"
		}
		if got, ok := table.Of(path); !ok || got.ID != want.ID || form == 1 && got != want {
			t.Errorf("Of(%q) = %+v, %t, want %+v", path, got, ok, want)
		}
	})
}
