package parse

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// amid is how a command of one language stands among others. Each text holds the
// command at %s, at %q as one word of a shell or at %e with its quotes escaped.
type amid struct {
	forms []string
	// simple goes around one command alone, whole around any command, and
	// line is a line and those around it.
	simple, whole, line []string
	// tools are the commands those texts run beside the one looked for.
	tools []string
}

func amids() []amid {
	return []amid{
		{
			forms: []string{
				"nmap -sV 198.51.100.7", "'nmap' -sV 198.51.100.7", `"nmap" -sV 198.51.100.7`, "n'ma'p -sV 198.51.100.7", `n"m"ap 198.51.100.7`,
				`\nmap 198.51.100.7`, "/usr/bin/nmap 198.51.100.7", `"/usr/bin/nmap" 198.51.100.7`, "nmap",
			},
			simple: []string{
				"%s", "sudo %s", "sudo -u www-data %s", "sudo -E -H --user=svc %s", "env A=b %s", "env -u A %s", "env -i %s", "timeout 5 %s", "timeout -s KILL 5s %s",
				"timeout -k 9 5m %s", "nohup %s", "nice -n 5 %s", "ionice -c 2 -n 7 %s", "stdbuf -oL %s", "proxychains -q -f /etc/pc.conf %s", "sshpass -p Word1 %s",
				"sshpass -f /tmp/word %s", "xargs -a list.txt %s", "xargs -I {} %s", "xargs -0 -n 1 -P 4 %s", "watch -n 5 %s", "doas -u operator %s", "setsid %s",
				"setsid -f %s", "coproc %s", "exec %s", "exec -a name %s", "command %s", "A=b %s", "A='b c' %s", "2>/dev/null %s", "</dev/null %s", "< hosts.txt %s", "> out.txt %s",
				">>out.txt %s", "&> out.txt %s", "%s --open", "%s>out.txt", "%s<hosts.txt", "%s <<< word",
			},
			whole: []string{
				"%s", "{ %s; }", "coproc { %s; }", "( %s )", "(%s)", "! %s", "time %s", "time -p %s", "f() { %s; }", "f () { %s; }", "function f { %s; }", "if %s; then :; fi", "if ! %s; then :; fi",
				"if [ -f x ]; then %s; else :; fi", "while %s; do :; done", "while read h; do %s; done < hosts.txt", "until %s; do :; done", "for h in a b; do %s; done",
				"case $x in y) %s ;; esac", `case $x in "a b") %s ;; *) : ;; esac`, "true && %s", "false || %s", "cd /tmp; %s", "echo x | %s", "[ -f x ] && %s", "[[ $a == b ]] && %s",
				"%s > out.txt", "%s >out.txt 2>&1", "%s &> /dev/null", "%s &>> log.txt", "%s >> log.txt 2>> err.txt", "%s 2>&1 | tee log.txt", "%s |& tee log.txt", "%s | sort -u",
				"%s || true", "%s && echo ok", "%s < hosts.txt", "%s 2>/dev/null || :", "bash -c %q", "/bin/bash -lc %q", "sudo sh -c %q", "ssh root@198.51.100.9 %q",
				"ssh -i /k -p 22 h %q", "eval %q", "su - svc -c %q", "kubectl exec p -- sh -c %q", "echo $(%s)", `echo "$(%s)"`, "x=$(%s)", "diff <(%s) y.txt", "cat < <(%s)", "ls > >(%s)",
				`echo "it's $(%s)"`, `echo 'C:\' $(%s)`, `echo "a \" b"; %s`, "local name; %s", "declare -A map; %s", "export -f scan; %s", "HOSTS=(dc01 'a b' fs01); %s", "command -v curl; %s",
			},
			line: []string{
				"%s", "%s &", "%s &>/dev/null &", "%s # a word", "echo `%s`", "f() {\n  %s\n}", "case $1 in\n  start) %s ;;\n  *) : ;;\nesac",
				"case $1 in\n  start)\n    %s\n    ;;\nesac", "if [ -f x ]\nthen %s\nelse :\nfi", "echo a \\\n  b\n%s", "echo a \\ \n%s", "echo \"cat <<EOF\"\n%s", "echo 'a << b'\n%s",
				"ls # <<EOF\n%s", "cat <<'E-O F' > x\nid\nE-O F\n%s", "cat <<-EOF.1\n\tid\n\tEOF.1\n%s", "cat <<\\EOF | sort\nid\nEOF\n%s", "echo $((1<<X))\n%s", "%s \\",
				"%s # then curl x; wget y", "HOSTS=(\n  dc01\n  'a b'\n)\n%s", "HOSTS=(\n  dc01\n); %s", "x=$(%s |\n  sort)", "x=$(\n  %s\n)", "scan() { %s\n}", "( %s\n)", "while read h\ndo %s\ndone < hosts.txt",
			},
			tools: []string{"tee", "sort", "bash", "sh", "ssh", "eval", "diff", "cat", "su", "kubectl", "ls", "command"},
		},
		{
			forms: []string{
				"whoami /all", "whoami.exe /all", `.\whoami.exe /all`, `C:\Windows\System32\whoami.exe /all`, `& 'C:\a b\whoami.exe' /all`, "whoami",
			},
			simple: []string{"%s", "%s > x.txt", "%s>x.txt", "%s 2>$null"},
			whole: []string{
				"%s", "$r = %s", "if ($x) { %s }", "if ($x) { 1 } else { %s }", "try { %s } catch { }", "foreach ($h in $l) { %s }", "<# a word #> %s", "<##>%s", "%s <# a word #>",
				"$a = 1; %s", "%s; $b = 2", "1..3 | % { %s }", "$r = (%s)", "$r = @(%s)", "[void](%s)", "%s | Out-Null", "$a = 'b@'; %s",
				"Write-Host \"say `\"a`\"\"; %s", "Write-Host 'C:\\'; %s", "$a = $b = %s", "& { %s }", "Invoke-Command -ScriptBlock { %s }", "$a = \"#\"; %s",
			},
			line: []string{
				"%s", "%s # a word", "$a = \"b@\"\n%s", "$a = 'b@'\n%s", "<# a\nb #> %s", "<# a\n b #>\n%s", "# a <# b\n%s", "function f {\n  %s\n}", "$a = @\"\nid\n\"@\n%s",
				"$a = @'\nid\n'@; %s", "'<#'\n%s", "%s # then certutil x; Get-Process", "Write-Host @\"\n<#\n\"@\n%s",
			},
			tools: []string{"invoke-command"},
		},
		{
			forms: []string{
				"whoami /all", "whoami.exe /all", `C:\Windows\System32\whoami.exe /all`, `"C:\Windows\System32\whoami.exe" /all`, "w^hoami /all", `who"am"i /all`,
				`%SystemRoot%\System32\whoami.exe /all`, "whoami",
			},
			simple: []string{"%s", "%s>x.txt", "%s > x.txt", "%s >nul 2>&1", "%s 2>nul", "%s<nul", ">nul %s", "2>nul %s", ">nul 2>&1 %s", "> x.txt %s", "call %s", `start "" %s`, "start /b %s", `start /min "a b" %s`},
			whole: []string{
				"%s", "if exist x %s", "if not exist x %s", "if not defined y %s", `if "%a%"=="b" %s`, "if /i %a% equ b %s",
				"if exist x (%s)", "if exist x (echo a) else (%s)", "if exist x (%s) else (echo a)", "for %%i in (1 2) do %s", "for /l %%i in (1,1,9) do @%s", "(%s)", "echo x | %s",
				"echo x & %s", `cd \ && %s`, "set a=b& %s", "%s | findstr x", "%s & echo done", "%s && echo ok", `cmd /c "%s"`, "cmd.exe /q /c %s", `cmd /C"%s"`,
				`schtasks /create /tn t /tr "%e" /f`, `forfiles /p c:\ /c "cmd /c %e"`, `wmic process call create "%e"`,
			},
			line: []string{
				"%s", "@%s", "%s ^\n /fo csv", "rem a word\n%s", ":label\n%s", "if exist x (\n  %s\n)", "if exist x (\n  echo a\n) else (\n  %s\n)", "echo a^\n b\n%s", "echo a^^\n%s", "%s ^",
			},
			tools: []string{"cmd", "cmd.exe", "findstr", "schtasks", "forfiles", "wmic"},
		},
		{
			forms: []string{
				"os.system('nmap 198.51.100.7')", `os.popen("nmap 198.51.100.7").read()`, "subprocess.run(['nmap', '-sV'])", "subprocess.run(args=['nmap', '-sV'])",
				"subprocess.run(\n ['nmap', # a word\n '-sV'])", "subprocess.Popen('nmap -sV', shell=True)", "subprocess.check_output(('nmap', '-sV'))", "subprocess.call(shlex.split('nmap -sV'))",
			},
			simple: []string{"%s", "r = %s", "print(%s)", "f(1, %s)", "%s or 1", "[%s]"},
			whole:  []string{"%s", "if x: %s", "a = 1; %s", "%s; b = 2", "try: %s", "import os; %s", "from os import path; %s"},
			line:   []string{"%s", "%s # a word", "import os, sys\n%s", "s = 'it' # it's\n%s", "x = f(1)\n%s", "def f():\n  %s", "'''\na (\n'''\n%s", "if x:\n  pass\nelse: %s", "class A:\n  def f(self):\n    %s", "x = {'a': 1,\n 'b': 2}\n%s"},
			tools:  []string{"os.system", "os.popen", "subprocess.run", "subprocess.popen", "subprocess.check_output", "subprocess.call"},
		},
	}
}

// place turns any number into a place in a list.
func place(i int, list []string) int { return (i%len(list) + len(list)) % len(list) }

// text writes the command of the numbers given: a number beyond a list picks
// a second text of it, which goes around the first. It is empty where one
// text cannot stand in the other.
func (a amid) text(form, simple, whole, line int) string {
	text := a.forms[place(form, a.forms)]
	around := []string{
		a.simple[place(simple, a.simple)], a.simple[place(simple/len(a.simple), a.simple)],
		a.whole[place(whole, a.whole)], a.whole[place(whole/len(a.whole), a.whole)], a.line[place(line, a.line)],
	}
	for i, one := range around {
		last := i == len(around)-1
		switch {
		case one == "%s":
			continue
		case strings.Contains(text, "\n") && !last, strings.Contains(one, "`") && strings.ContainsAny(text, "\\`"):
			return ""
		}
		text = strings.NewReplacer("%q", quoted(text), "%e", rxQuote.ReplaceAllString(text, `$1$1\"`), "%s", text).Replace(one)
		// Two brackets side by side are arithmetic.
		if strings.Contains(text, "((") && !strings.Contains(one, "((") {
			return ""
		}
	}
	// A command inside others is followed a bounded number of levels deep.
	if len(rxLevel.FindAllString(text, -1)) > maxNesting {
		return ""
	}
	return text
}

var (
	// rxQuote is a quote and the backslashes before it, which a program reads as escapes.
	rxQuote = regexp.MustCompile(`(\\*)"`)
	// rxLevel is what a command inside another stands behind.
	rxLevel = regexp.MustCompile("[({`]|\\bl?c [\"']|\\b(?:ssh|eval|exec p|if|for|call|start|cmd|cmd.exe|forfiles|schtasks|wmic)\\b")
)

// quoted writes a command as one word of a shell.
func quoted(line string) string {
	if !strings.Contains(line, "'") {
		return "'" + line + "'"
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(line) + `"`
}

// FuzzCommandAmid: a command is read whatever stands around it, once, and
// nothing that is no command is taken for one: no user, no file, no label.
func FuzzCommandAmid(f *testing.F) {
	for n, a := range amids() {
		for i := range max(len(a.forms), len(a.simple), len(a.whole), len(a.line)) {
			f.Add(n, i, 0, 0, 0)
			f.Add(n, 0, i, 0, 0)
			f.Add(n, 0, 0, i, 0)
			f.Add(n, 0, 0, 0, i)
		}
	}
	f.Fuzz(func(t *testing.T, n, form, simple, whole, line int) {
		all := amids()
		if n < 0 || n >= len(all) {
			t.Skip()
		}
		text := all[n].text(form, simple, whole, line)
		if text == "" {
			t.Skip()
		}
		want, times := []string{"nmap", "whoami", "whoami.exe"}, 0
		tools := toolNames(readers()[n](text))
		for _, tool := range tools {
			switch {
			case slices.Contains(want, tool):
				times++
			case !slices.Contains(all[n].tools, tool):
				t.Errorf("%q runs %q, which is no command of it", text, tool)
			}
		}
		if times != 1 {
			t.Errorf("%q runs its command %d times: %q", text, times, tools)
		}
	})
}
