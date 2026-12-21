package command

import (
	"strings"
	"testing"
)

func BenchmarkVersionInfo(b *testing.B) {
	for b.Loop() {
		versionInfo()
	}
}

func TestVersion(t *testing.T) {
	for _, flag := range []string{"", "-n", "--name"} {
		cmd := getVersion()
		var out strings.Builder
		cmd.SetOut(&out)
		cmd.SetArgs([]string{})
		if flag != "" {
			cmd.SetArgs([]string{flag})
		}
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if flag == "" {
			if !strings.HasPrefix(got, "mio version "+Version+"\nProtocol version: "+ProtocolVersion+"\n\n") || !strings.Contains(got, "\nRevision: ") {
				t.Fatalf("版本信息错误 %q", got)
			}
		} else if got != Version+"\n" {
			t.Fatalf("%s 输出错误 %q", flag, got)
		}
	}
}
