// db-analyze: refresh the SQLite query planner's index statistics (sqlite_stat1).
//
// Without them SQLite cannot tell which of two indexes leaves fewer events to
// read, and a stats page narrowed down to one site goes through the events of
// every site (db.RefreshPlannerStats).
//
// This is a MAINTENANCE command, not something the daemon should do: ANALYZE
// holds a write transaction for its entire run (60-70s on a 3.4GB database),
// during which event inserts fail with SQLITE_BUSY.  Run it while traffic is low,
// when `unmask doctor` asks for it: once there are enough events for the
// statistics to matter.  They persist, and those of a new installation's few
// events would slow the pages down later (db.PlannerStatsWanted).
//
// Usage:
//
//	unmask db-analyze                  # config.yml from the default path
//	unmask db-analyze -config PATH
package main

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

func cmdDBAnalyze(args []string) error {
	fs := flag.NewFlagSet("db-analyze", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config.yml")
	timeout := fs.Duration("timeout", 10*time.Minute, "abort if ANALYZE takes longer than this")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	s, err := loadSettings(*configPath)
	if err != nil {
		return err
	}
	conn, err := openDB(s)
	if err != nil {
		return err
	}
	defer conn.Close()

	if conn.Driver != db.DriverSQLite {
		fmt.Println("db-analyze: nothing to do (MariaDB/MySQL maintains its own index statistics)")
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	had, _ := conn.HasPlannerStats(ctx)
	fmt.Println("db-analyze: ANALYZE takes a write lock for its whole run; on a multi-GB")
	fmt.Println("            database that is a minute or so, and event inserts will block.")
	if had {
		fmt.Println("            (statistics already exist; this refreshes them)")
	}

	t0 := time.Now()
	if err := conn.RefreshPlannerStats(ctx); err != nil {
		return fmt.Errorf("analyze: %w", err)
	}
	fmt.Printf("db-analyze: statistics refreshed in %v\n", time.Since(t0).Round(time.Millisecond))
	if few, err := conn.FewEvents(ctx); err == nil && few {
		fmt.Printf("db-analyze: there are fewer than %s events yet.  Statistics of so few are out of date once\n"+
			"            there are many more: run this again when `unmask doctor` says so.\n", humanCount(db.PlannerStatsFrom))
	}
	return nil
}
