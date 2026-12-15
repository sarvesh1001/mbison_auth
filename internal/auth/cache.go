package auth

import (
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	defaultCacheShards         = 32 // must be power of 2
	defaultMaxEntriesPerShard = 2048
)

type cacheEntry[V any] struct {
	val       V
	expiresAt time.Time
}

type cacheShard[K comparable, V any] struct {
	mu     sync.RWMutex
	items  map[K]cacheEntry[V]
	writes uint64
}

// ttlCache is a lightweight, thread-safe, sharded in-memory TTL cache.
// It uses no background goroutines: expired entries are skipped on get and
// swept opportunistically during set to keep memory bounded.
type ttlCache[K comparable, V any] struct {
	ttl         time.Duration
	maxPerShard int
	shards      [defaultCacheShards]cacheShard[K, V]
	hash        func(K) uint64
}

func newTTLCache[K comparable, V any](ttl time.Duration, hash func(K) uint64) *ttlCache[K, V] {
	c := &ttlCache[K, V]{
		ttl:         ttl,
		maxPerShard: defaultMaxEntriesPerShard,
		hash:        hash,
	}
	for i := range c.shards {
		c.shards[i].items = make(map[K]cacheEntry[V])
	}
	return c
}

func (c *ttlCache[K, V]) get(key K) (V, bool) {
	if c == nil {
		var zero V
		return zero, false
	}
	idx := c.hash(key) & (defaultCacheShards - 1)
	s := &c.shards[idx]
	now := time.Now()

	s.mu.RLock()
	ent, ok := s.items[key]
	s.mu.RUnlock()

	if !ok || !now.Before(ent.expiresAt) {
		var zero V
		return zero, false
	}
	return ent.val, true
}

func (c *ttlCache[K, V]) set(key K, val V) {
	if c == nil {
		return
	}
	idx := c.hash(key) & (defaultCacheShards - 1)
	s := &c.shards[idx]
	now := time.Now()
	exp := now.Add(c.ttl)

	s.mu.Lock()
	s.items[key] = cacheEntry[V]{val: val, expiresAt: exp}
	s.writes++
	if s.writes&63 == 0 || len(s.items) > c.maxPerShard {
		for k, ent := range s.items {
			if !now.Before(ent.expiresAt) {
				delete(s.items, k)
			}
		}
		if len(s.items) > c.maxPerShard {
			excess := len(s.items) - c.maxPerShard
			for k := range s.items {
				if k == key {
					continue
				}
				delete(s.items, k)
				excess--
				if excess <= 0 {
					break
				}
			}
		}
	}
	s.mu.Unlock()
}

func (c *ttlCache[K, V]) delete(key K) {
	if c == nil {
		return
	}
	idx := c.hash(key) & (defaultCacheShards - 1)
	s := &c.shards[idx]
	s.mu.Lock()
	delete(s.items, key)
	s.mu.Unlock()
}

func (c *ttlCache[K, V]) deleteIf(fn func(K, V) bool) {
	if c == nil {
		return
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for k, ent := range s.items {
			if fn(k, ent.val) {
				delete(s.items, k)
			}
		}
		s.mu.Unlock()
	}
}

func hashInt64(k int64) uint64 {
	x := uint64(k)
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func hashUUID(u uuid.UUID) uint64 {
	var h uint64 = 14695981039346656037
	for _, b := range u {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return h
}