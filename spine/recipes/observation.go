package recipe

import (
	"net/http"
	"time"
)

// BoundedBody retains at most its configured number of bytes. Its zero value
// discards all bytes and records truncation when data is appended.
type BoundedBody struct {
	limit     int64
	data      []byte
	truncated bool
	discarded int64
}

// NewBoundedBody constructs a body retaining at most n bytes. A negative limit
// is treated as zero.
func NewBoundedBody(n int) BoundedBody {
	if n < 0 {
		n = 0
	}
	return BoundedBody{limit: int64(n)}
}

// Append adds data up to the body's limit. It returns the retained byte count.
func (b *BoundedBody) Append(data []byte) int {
	originalLength := len(data)
	remaining := b.limit - int64(len(b.data))
	if remaining < 0 {
		remaining = 0
	}
	if int64(len(data)) > remaining {
		data = data[:remaining]
		b.truncated = true
		b.discarded += int64(originalLength - len(data))
	}
	b.data = append(b.data, data...)
	return len(data)
}

// Bytes returns a copy of the retained body.
func (b BoundedBody) Bytes() []byte {
	data := make([]byte, len(b.data))
	copy(data, b.data)
	return data
}

// String returns the retained body as a string.
func (b BoundedBody) String() string { return string(b.data) }

// Len returns the retained byte count.
func (b BoundedBody) Len() int { return len(b.data) }

// Truncated reports whether Append discarded any bytes.
func (b BoundedBody) Truncated() bool { return b.truncated }

// Discarded returns the number of bytes not retained because of the limit.
func (b BoundedBody) Discarded() int64 { return b.discarded }

// Observation records one response and its derived facts.
type Observation struct {
	StatusCode int
	Status     string
	Headers    http.Header
	Body       BoundedBody
	Duration   time.Duration
	Signals    map[string]string
}

// NewObservation returns an observation with initialized headers and signals.
func NewObservation() *Observation {
	return &Observation{Headers: make(http.Header), Signals: make(map[string]string)}
}

// SetSignal records a derived fact.
func (o *Observation) SetSignal(key, value string) {
	if o.Signals == nil {
		o.Signals = make(map[string]string)
	}
	o.Signals[key] = value
}
