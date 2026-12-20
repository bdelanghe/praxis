//! praxis: runs the jobs agents prepare for Bobby. Replaces fleet-run.
//!
//! The pieces, bottom up:
//! - `digest`: sha256 and canonical JSON (what a signature binds).
//! - `clock`: ISO-8601 UTC without a date crate.
//! - `model`: Job, Manifest, Boundary, State, Run (data only).
//! - `journal`: the local write-ahead record (events, content-addressed scripts and logs).
//! - `fold`: current state and the named queries, derived on read from the journal.
//! - `env`: the explicit environment a job gets (never the caller's PATH).
//! - `run`: spawn a job, capture everything, never return an empty failure.
//! - `injob`: the verbs a job calls (every GitHub call through cake, rate limits waited out; `praxis gh` refused;
//!   `praxis once` and `praxis github`: work already done is skipped; `praxis wait`: every wait logged).
//! - `approval`: bind a chitin-approved intent to a job by its digest (one job, or a batch of safe jobs).
//! - `widening`: what widens a job, from its signed fields; a widening is signed alone, never in a batch.
//! - `chitin`: argv for queueing an intent and reporting back (no shell strings).
//! - `facto`: the graph projection and its HTTP sync.
//! - `import`: the one-time read of fleet-run's pending jobs, and of fleet-decisions scripts by their declared names,
//!   each retired into retired/ after its job's first real run.
//! - `sandbox`, `remote`: the sandbox-exec, Lima and ssh boundaries `run` launches.
//! - `secrets`: 1Password items resolved per job and scrubbed from output.
//! - `report`: node facts and execution reports.
//! - `place`: node kinds and their limits (phobos, Planar, exe.dev), and the chooser.
//! - `live`: the one live-run check per name, Praxis's journal and start-run.sh's records, that both of them ask.
//! - `policy`: read-only jobs that need no signature, and classes that say which seat may sign a routine job
//!   for Bobby.
//! - `ops`: the verbs (queue, run, retire, resume) over the journal.
//! - `nodesync`: moving jobs to a node and results back over one forced ssh command.
//! - `out`: the two output boundaries: display text only as `Shown` (the only code that touches stdout/stderr), and
//!   the one JSON writer that escapes every hidden character (lossless).
//! - `page`: the run list as a tailnet page (`praxis serve-runs`): the page, its JSON, WebMCP and change events.

pub mod approval;
pub mod chitin;
pub mod clock;
pub mod digest;
pub mod env;
pub mod facto;
pub mod fold;
pub mod import;
pub mod injob;
pub mod journal;
pub mod live;
pub mod model;
pub mod name;
pub mod nodesync;
pub mod ops;
pub mod out;
pub mod page;
pub mod place;
pub mod policy;
pub mod remote;
pub mod report;
pub mod run;
pub mod sandbox;
pub mod secrets;
pub mod widening;
