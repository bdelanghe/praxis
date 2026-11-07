# Named queries

Basis derives its rows from these on read. Each is also implemented over the local journal
(`src/fold.rs`, `praxis query <name>`), which is what the tests pin; the cypher below asks facto the same
question of graph `praxis` (see `src/facto.rs` for the projection). **The cypher is NOT yet run against a
live facto** (this seat could not reach it): the dialect is taken from `hosting-watch/inventory.ts`
(`MATCH ... RETURN ... ORDER BY ... SKIP n LIMIT 100`; facto caps a result at 100 rows). Verify each with
`praxis sync` into a scratch graph before Basis uses it.

`state` on Job/Sitting vertices is the fold of their State facts at the last `praxis sync`; the State
vertices hold the history.

## praxis.waiting
```
MATCH (j:Job) WHERE j.state IN ['waiting','running','awaiting-hands'] AND j.sitting IS NULL
RETURN j.job_id AS id, j.title AS title, j.why AS why, j.asker AS asker, j.boundary AS boundary, j.state AS state, j.link AS link, j.created_at AS created_at
ORDER BY created_at, id
```
```
MATCH (s:Sitting) WHERE s.state IN ['waiting','running','awaiting-hands']
RETURN s.sitting_id AS id, s.title AS title, s.asker AS asker, s.state AS state, s.link AS link, s.created_at AS created_at
ORDER BY created_at, id
```
Page both with `SKIP n LIMIT 100`. Retired jobs are absent, so a regenerated page has no dead link.

## praxis.awaiting-you
```
MATCH (j:Job) WHERE j.state = 'awaiting-hands'
RETURN j.job_id AS id, j.title AS title, j.hands AS instruction, j.link AS link
ORDER BY id
```

## praxis.sitting-steps (param: sitting)
```
MATCH (j:Job) WHERE j.sitting = $sitting
RETURN j.ord AS ord, j.job_id AS id, j.title AS title, j.state AS state, j.link AS link
ORDER BY ord
```

## praxis.job-runs (param: job)
```
MATCH (j:Job)-[:has_run]->(r:Run) WHERE j.job_id = $job
RETURN r.started_at AS started_at, r.ended_at AS ended_at, r.exit AS exit, r.ok AS ok, r.summary AS summary, r.output_digest AS output_digest
ORDER BY started_at
```

## praxis.recent-done (param: since)
```
MATCH (j:Job) WHERE j.state IN ['done','failed'] AND j.created_at >= $since
RETURN j.job_id AS id, j.title AS title, j.state AS state, j.link AS link
ORDER BY id
```
(`created_at` stands in for the finished time here; the journal query uses the State fact's time. Use the
State vertices for an exact answer.)
