package db

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mkilijanek/artex/db/dbtest"
)

// pgClientEnv is the environment of pg_dump and psql for the database of dsn: the connection goes through
// the PG* variables, so that no password is on a command line.
func pgClientEnv(t *testing.T, dsn string) []string {
	t.Helper()
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		t.Fatal("the temporary database DSN cannot be parsed")
	}
	sslmode := "disable"
	if cfg.TLSConfig != nil {
		sslmode = "require"
	}
	env := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PG") {
			env = append(env, kv)
		}
	}
	return append(env,
		"PGHOST="+cfg.Host, "PGPORT="+strconv.Itoa(int(cfg.Port)), "PGUSER="+cfg.User,
		"PGPASSWORD="+cfg.Password, "PGDATABASE="+cfg.Database, "PGSSLMODE="+sslmode)
}

var clientMajor = regexp.MustCompile(`\(PostgreSQL\) (\d+)`)

// requirePGClient fails, it never skips (the upgrade gate counts a skip as a failure), unless tool is on PATH
// with a major version of at least the server's: an older pg_dump refuses a newer server.
func requirePGClient(t *testing.T, tool string, serverMajor int) {
	t.Helper()
	out, err := exec.Command(tool, "--version").Output()
	if err != nil {
		t.Fatalf("%s is not on PATH (%v): the dump and restore test needs the PostgreSQL %d client tools", tool, err, serverMajor)
	}
	m := clientMajor.FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("%s --version printed no PostgreSQL version", tool)
	}
	if v, _ := strconv.Atoi(m[1]); v < serverMajor {
		t.Fatalf("%s is PostgreSQL %d, the server is %d: install the client tools of PostgreSQL %d or newer", tool, v, serverMajor, serverMajor)
	}
}

// runPGClient runs tool and fails with its exit status. Its standard error is only shown when it carries no
// secret (a PostgreSQL message can quote a row or the connection).
func runPGClient(t *testing.T, ctx context.Context, env []string, stdin []byte, stdout *bytes.Buffer, tool string, args ...string) {
	t.Helper()
	var stderr bytes.Buffer
	c := exec.CommandContext(ctx, tool, args...)
	c.Env, c.Stdout, c.Stderr = env, stdout, &stderr
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	if err := c.Run(); err != nil {
		msg := stderr.String()
		if kind, found := dbtest.FindSecret(msg); found {
			msg = fmt.Sprintf("(standard error withheld: it contains the %s)", kind)
		} else if len(msg) > 2000 {
			msg = msg[:2000] + " ..."
		}
		t.Fatalf("%s failed (%v): %s", tool, err, msg)
	}
}

// Gate scenario D, check D7b (#393): a database restored from a dump of a fully migrated database, with the
// restore of README "Backups" (pg_dump's plain SQL into psql, into a freshly created database), starts with
// "drift: none" and lists exactly the reference catalog. Before the catalog normalized the AND nesting of
// constraints, the CHECK of migration 5024 (BETWEEN ... AND ... AND ...) came back flattened and every such
// start reported "changed constraint asm_api_response_declarations.asm_api_response_declarations_description_check".
// The test also catches any later object whose definition PostgreSQL does not deparse to a fixed point.
func TestUpgradeDumpAndRestoreIntoAFreshDatabaseHasNoDrift(t *testing.T) {
	srv := dbtest.RequireServer(t)
	src := dbtest.TempDatabase(t, srv, "dumpsrc")
	d := startup(t, src.DSN)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var major int
	if err := d.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int / 10000`).Scan(&major); err != nil {
		t.Fatal("read the server version failed")
	}
	requirePGClient(t, "pg_dump", major)
	requirePGClient(t, "psql", major)

	var dump bytes.Buffer
	runPGClient(t, ctx, pgClientEnv(t, src.DSN), nil, &dump, "pg_dump")
	if !strings.Contains(dump.String(), "asm_api_response_declarations_description_check") {
		t.Fatal("the dump does not contain the CHECK of migration 5024")
	}

	dst := dbtest.TempDatabase(t, srv, "dumpdst")
	var out bytes.Buffer
	runPGClient(t, ctx, pgClientEnv(t, dst.DSN), dump.Bytes(), &out, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1")

	// The restored database lists exactly the reference catalog ...
	if diff := dbtest.DiffLines(loadReference(t), dbtest.Lines(dst.Catalog(t, dst.Conn(t)))); len(diff) > 0 {
		t.Errorf("catalog of the restored database differs from %s (%d objects):\n  %s", referenceFile, len(diff), strings.Join(diff, "\n  "))
	}
	// ... and the server's start on it reports no drift.
	logs := dbtest.CaptureLog(t)
	startup(t, dst.DSN)
	text := logs()
	dbtest.AssertNoSecret(t, "startup log", text)
	if !strings.Contains(text, "[schema] drift: none (") {
		var drift []string
		for _, l := range strings.Split(text, "\n") {
			if strings.Contains(l, "[schema] drift") {
				drift = append(drift, l)
			}
		}
		t.Fatalf("the start on the restored database did not report \"drift: none\":\n  %s", strings.Join(drift, "\n  "))
	}
}
