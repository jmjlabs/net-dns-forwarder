package cache

import (
	"container/list"
	"fmt"
	"sync"
	"time"

	"github.com/jmjlabs/net-dns-forwarder/internal/dnswire"
)

type cacheEntry struct {
	key       string
	storedAt  time.Time
	expiresAt time.Time
	msg       dnswire.Message
}

// Clock abstracts current time retrieval for deterministic TTL decay tests.
type Clock func() time.Time

// Cache implements a bounded thread-safe DNS response LRU with dynamic RFC 1035 TTL countdown.
type Cache struct {
	maxEntries  int
	negativeTTL time.Duration
	clock       Clock

	mu    sync.Mutex
	order *list.List
	items map[string]*list.Element
}

// New constructs a DNS response Cache with bounded capacity and negative NXDOMAIN caching TTL.
func New(maxEntries int, negativeTTL time.Duration, clk Clock) *Cache {
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	if negativeTTL <= 0 {
		negativeTTL = 60 * time.Second
	}
	if clk == nil {
		clk = time.Now
	}
	return &Cache{
		maxEntries:  maxEntries,
		negativeTTL: negativeTTL,
		clock:       clk,
		order:       list.New(),
		items:       make(map[string]*list.Element, maxEntries),
	}
}

// MakeKey builds a normalized cache key from domain name, QTYPE, and QCLASS.
func MakeKey(q dnswire.Question) string {
	qClass := q.Class
	if qClass == 0 {
		qClass = dnswire.ClassIN
	}
	return fmt.Sprintf("%s|%d|%d", dnswire.NormalizeName(q.Name), q.Type, qClass)
}

// Get retrieves a cached DNS response and decrements all resource-record TTLs by elapsed wall time.
func (c *Cache) Get(q dnswire.Question, txID uint16) (dnswire.Message, bool) {
	key := MakeKey(q)
	now := c.clock()

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return dnswire.Message{}, false
	}
	ent := elem.Value.(*cacheEntry)
	if !now.Before(ent.expiresAt) {
		c.order.Remove(elem)
		delete(c.items, key)
		return dnswire.Message{}, false
	}

	c.order.MoveToFront(elem)
	elapsedSec := uint32(now.Sub(ent.storedAt).Seconds())

	cloned := cloneMessageWithTTLDecay(ent.msg, elapsedSec)
	cloned.Header.ID = txID
	cloned.Header.AA = false
	cloned.Header.RA = true
	return cloned, true
}

// Put stores a NOERROR or NXDOMAIN DNS response using the minimum positive record TTL.
func (c *Cache) Put(q dnswire.Question, msg dnswire.Message) bool {
	if msg.Header.TC {
		return false
	}
	if msg.Header.Rcode != dnswire.RcodeNoError && msg.Header.Rcode != dnswire.RcodeNXDomain {
		return false
	}

	var ttlDur time.Duration
	if msg.Header.Rcode == dnswire.RcodeNXDomain {
		ttlDur = c.negativeTTL
	} else {
		minTTL := minRecordTTL(msg)
		if minTTL == 0 {
			return false
		}
		ttlDur = time.Duration(minTTL) * time.Second
	}

	now := c.clock()
	key := MakeKey(q)
	saved := cloneMessageWithTTLDecay(msg, 0)

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, exists := c.items[key]; exists {
		ent := elem.Value.(*cacheEntry)
		ent.storedAt = now
		ent.expiresAt = now.Add(ttlDur)
		ent.msg = saved
		c.order.MoveToFront(elem)
		return true
	}

	if c.order.Len() >= c.maxEntries {
		oldest := c.order.Back()
		if oldest != nil {
			c.order.Remove(oldest)
			delete(c.items, oldest.Value.(*cacheEntry).key)
		}
	}

	elem := c.order.PushFront(&cacheEntry{
		key:       key,
		storedAt:  now,
		expiresAt: now.Add(ttlDur),
		msg:       saved,
	})
	c.items[key] = elem
	return true
}

// Flush clears all cached DNS entries.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.order = list.New()
	c.items = make(map[string]*list.Element, c.maxEntries)
	c.mu.Unlock()
}

// Len returns the current number of cached entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

func minRecordTTL(msg dnswire.Message) uint32 {
	var min uint32
	found := false
	for _, sec := range [][]dnswire.ResourceRecord{msg.Answers, msg.Authorities, msg.Additionals} {
		for _, rr := range sec {
			if !found || rr.TTL < min {
				min = rr.TTL
				found = true
			}
		}
	}
	return min
}

func cloneMessageWithTTLDecay(m dnswire.Message, elapsed uint32) dnswire.Message {
	decaySlice := func(in []dnswire.ResourceRecord) []dnswire.ResourceRecord {
		if len(in) == 0 {
			return nil
		}
		out := make([]dnswire.ResourceRecord, len(in))
		for i, rr := range in {
			copied := rr
			if copied.TTL > elapsed {
				copied.TTL -= elapsed
			} else {
				copied.TTL = 1
			}
			out[i] = copied
		}
		return out
	}
	qCopy := make([]dnswire.Question, len(m.Questions))
	copy(qCopy, m.Questions)

	return dnswire.Message{
		Header:      m.Header,
		Questions:   qCopy,
		Answers:     decaySlice(m.Answers),
		Authorities: decaySlice(m.Authorities),
		Additionals: decaySlice(m.Additionals),
	}
}
