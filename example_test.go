package dmarcsum_test

import (
	"fmt"
	"log"
	"path/filepath"

	"github.com/thanhan92f1/dmarcsum"
)

func ExampleSummarize() {
	srcs, err := dmarcsum.ExtractFile(filepath.Join("testdata", "reports"), dmarcsum.DefaultLimits())
	if err != nil {
		log.Fatal(err)
	}
	sum := dmarcsum.Summarize(dmarcsum.Reports(srcs), dmarcsum.Filter{})
	fmt.Printf("%d reports, %d messages, %d failed DMARC\n", sum.Reports, sum.Total.Messages, sum.Total.DMARCFail)
	for _, g := range sum.TopFailing(2) {
		fmt.Printf("%s: %d\n", g.Key, g.DMARCFail)
	}
	// Output:
	// 3 reports, 182 messages, 29 failed DMARC
	// 198.51.100.7: 20
	// 203.0.113.99: 7
}
