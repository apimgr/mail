package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const ownerPurgeBatchSize = 500

// OwnerResourceTables finds server database tables that store owner resources.
func OwnerResourceTables(tx *sql.Tx) ([]string, error) {
	rows, err := tx.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('owners','api_tokens')`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return nil, err
		}
		columns, err := tx.Query(`PRAGMA table_info("` + quoteSQLiteIdentifier(table) + `")`)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		found := false
		for columns.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = columns.Close()
				_ = rows.Close()
				return nil, err
			}
			if name == "owner_id" {
				found = true
			}
		}
		if err := columns.Close(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if found {
			tables = append(tables, table)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return tables, nil
}

// CountOwnerResources counts non-system resources associated with an owner.
func (db *DB) CountOwnerResources(ctx context.Context, ownerID string) (int64, error) {
	if db == nil || db.ServerReadDB == nil {
		return 0, nil
	}
	tx, err := db.ServerReadDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	return countOwnerResourcesTx(ctx, tx, ownerID)
}

// PurgeIdleOwners removes owners with no resources and no token use past days.
func (db *DB) PurgeIdleOwners(ctx context.Context, days int, now time.Time) (int64, error) {
	if days <= 0 || db == nil || db.ServerDB == nil {
		return 0, nil
	}
	cutoff := now.UTC().AddDate(0, 0, -days).Unix()
	var removed int64
	err := db.Write(ctx, func(tx *sql.Tx) error {
		removed = 0
		tables, err := OwnerResourceTables(tx)
		if err != nil {
			return fmt.Errorf("inspect owner resource tables: %w", err)
		}
		query := `SELECT id FROM owners WHERE id <> 'system' AND last_seen_at <= ?`
		for _, table := range tables {
			query += ` AND NOT EXISTS (SELECT 1 FROM "` + quoteSQLiteIdentifier(table) + `" WHERE owner_id = owners.id)`
		}
		query += ` ORDER BY last_seen_at, id LIMIT ` + fmt.Sprint(ownerPurgeBatchSize)
		rows, err := tx.QueryContext(ctx, query, cutoff)
		if err != nil {
			return fmt.Errorf("select idle owners: %w", err)
		}
		var ownerIDs []string
		for rows.Next() {
			var ownerID string
			if err := rows.Scan(&ownerID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read idle owner: %w", err)
			}
			ownerIDs = append(ownerIDs, ownerID)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate idle owners: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close idle owner query: %w", err)
		}
		for _, ownerID := range ownerIDs {
			result, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id = ? AND id <> 'system' AND last_seen_at <= ?`, ownerID, cutoff)
			if err != nil {
				return fmt.Errorf("delete idle owner: %w", err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("count deleted idle owners: %w", err)
			}
			removed += count
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

func countOwnerResourcesTx(ctx context.Context, tx *sql.Tx, ownerID string) (int64, error) {
	tables, err := OwnerResourceTables(tx)
	if err != nil {
		return 0, err
	}
	var count int64
	for _, table := range tables {
		var rows int64
		query := `SELECT COUNT(*) FROM "` + quoteSQLiteIdentifier(table) + `" WHERE owner_id = ?`
		if err := tx.QueryRowContext(ctx, query, ownerID).Scan(&rows); err != nil {
			return 0, err
		}
		count += rows
	}
	return count, nil
}

func quoteSQLiteIdentifier(identifier string) string {
	return strings.ReplaceAll(identifier, `"`, `""`)
}
