package database

import (
	"context"
	"fmt"
	"time"
)

// IPBlockRecord is a persisted temporary IP block.
type IPBlockRecord struct {
	IP           string
	Reason       string
	BlockedAt    int64
	ExpiresAt    int64
	OffenseCount int
	AutoBlocked  bool
}

// LoadIPBlocks returns active temporary blocks and removes expired rows.
func (db *DB) LoadIPBlocks(ctx context.Context, now time.Time) ([]IPBlockRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := db.ServerDB.ExecContext(ctx, `DELETE FROM ip_blocks WHERE expires_at <= ?`, now.UTC().Unix()); err != nil {
		return nil, fmt.Errorf("remove expired IP blocks: %w", err)
	}
	rows, err := db.ServerReadDB.QueryContext(ctx, `SELECT ip, reason, blocked_at, expires_at, offense_count, auto_blocked FROM ip_blocks WHERE expires_at > ?`, now.UTC().Unix())
	if err != nil {
		return nil, fmt.Errorf("load IP blocks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var records []IPBlockRecord
	for rows.Next() {
		var record IPBlockRecord
		var automatic int
		if err := rows.Scan(&record.IP, &record.Reason, &record.BlockedAt, &record.ExpiresAt, &record.OffenseCount, &automatic); err != nil {
			return nil, fmt.Errorf("read IP block: %w", err)
		}
		record.AutoBlocked = automatic != 0
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read IP blocks: %w", err)
	}
	return records, nil
}

// PutIPBlock inserts or extends a temporary block while retaining its offense count.
func (db *DB) PutIPBlock(ctx context.Context, record IPBlockRecord) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := db.ServerDB.ExecContext(ctx, `INSERT INTO ip_blocks (ip, reason, blocked_at, expires_at, offense_count, auto_blocked) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, blocked_at=excluded.blocked_at, expires_at=excluded.expires_at, offense_count=ip_blocks.offense_count+1, auto_blocked=excluded.auto_blocked`, record.IP, record.Reason, record.BlockedAt, record.ExpiresAt, record.OffenseCount, record.AutoBlocked)
	if err != nil {
		return fmt.Errorf("persist IP block: %w", err)
	}
	return nil
}

// DeleteIPBlock removes a temporary block for an address.
func (db *DB) DeleteIPBlock(ctx context.Context, ip string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := db.ServerDB.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip = ?`, ip); err != nil {
		return fmt.Errorf("remove IP block: %w", err)
	}
	return nil
}
