package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

type sqlExpectation struct {
	kind      string
	contains  string
	rows      [][]driver.Value
	affected  int64
	err       error
	checkArgs func([]driver.NamedValue) error
}

type scriptedSQL struct {
	expectations []sqlExpectation
	index        int
	committed    bool
	rolledBack   bool
}

type scriptedDriver struct{ state *scriptedSQL }
type scriptedConn struct{ state *scriptedSQL }
type scriptedTx struct{ state *scriptedSQL }
type scriptedRows struct {
	columns []string
	rows    [][]driver.Value
	index   int
}

var scriptedDriverSequence atomic.Uint64

func openScriptedDB(t *testing.T, expectations ...sqlExpectation) (*sql.DB, *scriptedSQL) {
	t.Helper()
	state := &scriptedSQL{expectations: expectations}
	name := fmt.Sprintf("keel-scripted-%d", scriptedDriverSequence.Add(1))
	sql.Register(name, scriptedDriver{state: state})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db, state
}

func (d scriptedDriver) Open(string) (driver.Conn, error) { return &scriptedConn{state: d.state}, nil }
func (c *scriptedConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("Prepare not supported by scripted driver")
}
func (c *scriptedConn) Close() error              { return nil }
func (c *scriptedConn) Begin() (driver.Tx, error) { return &scriptedTx{state: c.state}, nil }
func (c *scriptedConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &scriptedTx{state: c.state}, nil
}

func (c *scriptedConn) next(kind, query string, args []driver.NamedValue) (sqlExpectation, error) {
	if c.state.index >= len(c.state.expectations) {
		return sqlExpectation{}, fmt.Errorf("unexpected %s: %s", kind, compactSQL(query))
	}
	expectation := c.state.expectations[c.state.index]
	c.state.index++
	if expectation.kind != kind {
		return sqlExpectation{}, fmt.Errorf("expected %s, received %s: %s", expectation.kind, kind, compactSQL(query))
	}
	if !strings.Contains(compactSQL(query), compactSQL(expectation.contains)) {
		return sqlExpectation{}, fmt.Errorf("query mismatch: expected %q, received %q", compactSQL(expectation.contains), compactSQL(query))
	}
	if expectation.checkArgs != nil {
		if err := expectation.checkArgs(args); err != nil {
			return sqlExpectation{}, err
		}
	}
	return expectation, expectation.err
}

func (c *scriptedConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, err := c.next("exec", query, args)
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(e.affected), nil
}

func (c *scriptedConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	e, err := c.next("query", query, args)
	if err != nil {
		return nil, err
	}
	columns := []string{}
	if len(e.rows) > 0 {
		columns = make([]string, len(e.rows[0]))
		for i := range columns {
			columns[i] = fmt.Sprintf("column_%d", i)
		}
	}
	return &scriptedRows{columns: columns, rows: e.rows}, nil
}

func (r *scriptedRows) Columns() []string { return r.columns }
func (r *scriptedRows) Close() error      { return nil }
func (r *scriptedRows) Next(dest []driver.Value) error {
	if r.index >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.index])
	r.index++
	return nil
}
func (tx *scriptedTx) Commit() error {
	tx.state.committed = true
	return nil
}
func (tx *scriptedTx) Rollback() error {
	tx.state.rolledBack = true
	return nil
}

func compactSQL(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func testBytesOf(length int, seed byte) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = seed + byte(i)
	}
	return out
}
