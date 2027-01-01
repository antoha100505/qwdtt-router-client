package keenetic

import (
	"reflect"
	"testing"
)

func TestWithoutLDPath(t *testing.T) {
	got := withoutLDPath([]string{"PATH=/bin", "LD_LIBRARY_PATH=/opt/lib", "LD_PRELOAD=x"})
	if want := []string{"PATH=/bin"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}
