// Package dmarcsum parses and summarises DMARC aggregate (RUA) reports.
//
// It understands the aggregate report schema of RFC 7489 and tolerates the
// additional elements introduced by RFC 9990 (DMARCbis). Reports can be read
// from raw XML, gzip, zip, single RFC 5322 messages (.eml) and mbox files;
// see [Extract]. Every decoding step is bounded by [Limits] so that hostile
// input (decompression bombs, huge documents, deeply nested archives) cannot
// exhaust memory.
//
// A typical program extracts reports from files, then calls [Summarize]:
//
//	srcs, err := dmarcsum.ExtractFile("reports/", dmarcsum.DefaultLimits())
//	sum := dmarcsum.Summarize(dmarcsum.Reports(srcs), dmarcsum.Filter{})
//	fmt.Println(sum.Total.Messages, sum.Total.DMARCFail)
//
// The package never performs network access by itself.
package dmarcsum
