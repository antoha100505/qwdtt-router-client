package datapath

import "testing"

func BenchmarkPktBuf(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		putPktBuf(getPktBuf(1280))
	}
}
