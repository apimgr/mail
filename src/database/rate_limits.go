package database

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type RateLimitRecord struct {
	Key         string
	Count       int64
	Previous    int64
	WindowStart int64
}

func (db *DB) LoadRateLimits(ctx context.Context) ([]RateLimitRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := db.ServerReadDB.QueryContext(ctx, "SELECT key, count, prev_count, window_start FROM rate_limits")
	if err != nil {
		return nil, fmt.Errorf("load rate-limit counters: %w", err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]RateLimitRecord, 0)
	for rows.Next() {
		var record RateLimitRecord
		if err := rows.Scan(&record.Key, &record.Count, &record.Previous, &record.WindowStart); err != nil {
			return nil, fmt.Errorf("read rate-limit counter: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read rate-limit counters: %w", err)
	}
	return records, nil
}

func (db *DB) FlushRateLimits(ctx context.Context, records []RateLimitRecord, now time.Time) error {
	if len(records) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return db.WithTransaction(ctx, db.ServerDB, func(tx *sql.Tx) error {
		statement := `INSERT INTO rate_limits (key, count, prev_count, window_start, updated_at)
				VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET count=excluded.count, prev_count=excluded.prev_count, window_start=excluded.window_start, updated_at=excluded.updated_at`
		for _, record := range records {
			if _, err := tx.ExecContext(ctx, statement, record.Key, record.Count, record.Previous, record.WindowStart, now.UTC().Unix()); err != nil {
				return fmt.Errorf("save rate-limit counter: %w", err)
			}
		}
		return nil
	})
}

// MigrateRateLimitKeys replaces legacy identity-bearing keys with keyed digests.
func (db *DB) MigrateRateLimitKeys(ctx context.Context, secret []byte) error {
	if len(secret) == 0 {
		return fmt.Errorf("rate-limit key secret is empty")
	}
	records, err := db.LoadRateLimits(ctx)
	if err != nil {
		return err
	}
	type migration struct {
		record RateLimitRecord
		newKey string
	}
	migrations := make([]migration, 0, len(records))
	for _, record := range records {
		if isHashedRateLimitKey(record.Key) {
			continue
		}
		windowSep := strings.LastIndexByte(record.Key, ':')
		if windowSep < 1 {
			continue
		}
		if _, err := strconv.Atoi(record.Key[windowSep+1:]); err != nil {
			continue
		}
		classSep := strings.LastIndexByte(record.Key[:windowSep], ':')
		if classSep < 1 {
			continue
		}
		identity, class := record.Key[:classSep], record.Key[classSep+1:windowSep]
		if !isRateLimitClass(class) {
			continue
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte(identity))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(class))
		migrations = append(migrations, migration{
			record: record,
			newKey: hex.EncodeToString(mac.Sum(nil)) + record.Key[windowSep:],
		})
	}
	if len(migrations) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return db.WithTransaction(ctx, db.ServerDB, func(tx *sql.Tx) error {
		now := time.Now().UTC().Unix()
		for _, item := range migrations {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limits (key, count, prev_count, window_start, updated_at)
				VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET count=MAX(rate_limits.count, excluded.count),
				prev_count=MAX(rate_limits.prev_count, excluded.prev_count),
				window_start=MIN(rate_limits.window_start, excluded.window_start),
				updated_at=MAX(rate_limits.updated_at, excluded.updated_at)`, item.newKey, item.record.Count, item.record.Previous, item.record.WindowStart, now); err != nil {
				return fmt.Errorf("rekey rate-limit counter: %w", err)
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM rate_limits WHERE key = ?", item.record.Key); err != nil {
				return fmt.Errorf("remove legacy rate-limit key: %w", err)
			}
		}
		return nil
	})
}

func isHashedRateLimitKey(key string) bool {
	separator := strings.LastIndexByte(key, ':')
	if separator != 64 {
		return false
	}
	if _, err := strconv.Atoi(key[separator+1:]); err != nil {
		return false
	}
	_, err := hex.DecodeString(key[:separator])
	return err == nil
}

func isRateLimitClass(class string) bool {
	switch class {
	case "global", "read", "write", "health", "strict", "auth_failures":
		return true
	default:
		return false
	}
}
