package wrapper

import "testing"

func TestArgsContainGlob(t *testing.T) {
	yes := [][]string{{"/root/x/*"}, {"-l", "a?.txt"}, {"file[0-9].bin"}, {"/p/*.js"}}
	no := [][]string{{"-l", "/root/x"}, {"plain.txt"}, {"-sS", "http://t/"}, {"/root/dir"}}
	for _, a := range yes {
		if !argsContainGlob(a) {
			t.Fatalf("expected glob in %v", a)
		}
	}
	for _, a := range no {
		if argsContainGlob(a) {
			t.Fatalf("did not expect glob in %v", a)
		}
	}
}

func TestIsBlank(t *testing.T) {
	if !isBlank([]byte("   \n\t")) {
		t.Fatal("whitespace should be blank")
	}
	if isBlank([]byte("x")) {
		t.Fatal("x is not blank")
	}
}
