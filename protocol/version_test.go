package protocol

import "testing"

func TestProtocolMajor(t *testing.T) {
	for v, want := range map[string]byte{"4.0.0": 4, "4.9.2": 4, "10.0.0": 10, "255.0.0": 255} {
		got, err := Major(v)
		if err != nil || got != want {
			t.Fatalf("%s 大版本错误 %d, %v", v, got, err)
		}
	}
	for _, v := range []string{"", "4", "x.0.0", "-1.0.0", "256.0.0"} {
		if _, err := Major(v); err == nil {
			t.Fatalf("接受了无效大版本 %q", v)
		}
	}
}

func TestCheckProtocol(t *testing.T) {
	for _, v := range []string{"4.0.0", "4.9.2", "3.9.9", "5.0.0"} {
		peer, err := Major(v)
		if err != nil {
			t.Fatal(err)
		}
		if (CheckVersion(peer) == nil) != (peer == 4) {
			t.Fatalf("协议兼容性判断错误 %s", v)
		}
	}
}

func BenchmarkProtocolMajor(b *testing.B) {
	for b.Loop() {
		if _, err := Major(Version); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheckProtocol(b *testing.B) {
	for b.Loop() {
		if err := CheckVersion(4); err != nil {
			b.Fatal(err)
		}
	}
}
