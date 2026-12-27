package privatefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestOpenProtectsNewAndExistingFile(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, existing := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "log")
		if existing {
			if err := os.WriteFile(path, []byte("old"), 0666); err != nil {
				t.Fatal(err)
			}
		}
		f, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		want, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		control, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}
		_, entries, _ := strings.Cut(sd.String(), "(")
		_, wantEntries, _ := strings.Cut(want.String(), "(")
		if control&windows.SE_DACL_PROTECTED == 0 || entries != wantEntries {
			t.Fatalf("DACL = %s, want %s", sd.String(), want.String())
		}
	}
}
