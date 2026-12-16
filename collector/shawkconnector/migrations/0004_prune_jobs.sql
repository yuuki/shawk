-- Deletes the rows of the processes of Slurm jobs (units slurm/..., as
-- slurmJobUnit of the connector) last seen before a cutoff, at most
-- max_rows per table, for job_retention (docs/design.md §5.1): edges,
-- whose wire protocols go with them (ON DELETE CASCADE), Unix edges,
-- listeners whose latest owner is such a process, owners of listeners and
-- of Unix listeners; then those processes last seen before the cutoff that
-- no row refers to any more. The tables are taken in the order of
-- shawk.prune(), so that two prunes do not deadlock. A write takes
-- processes before edges, so one that brings back a process being deleted
-- can deadlock with a prune: PostgreSQL aborts one of the two, and the
-- connector tries it again.
-- known_dependencies is left to shawk.prune(): it is per service, which
-- tells no job from another process, and it is what tells a dependency
-- that comes back from one that is new.
CREATE FUNCTION shawk.prune_jobs(cutoff timestamptz, max_rows integer DEFAULT 10000) RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
  n bigint;
  total bigint := 0;
BEGIN
  PERFORM pg_advisory_xact_lock_shared(1936220535);  -- 0x73686177, see Migrate

  DELETE FROM shawk.edges WHERE last_seen < cutoff AND id IN (
    SELECT e.id FROM shawk.edges e JOIN shawk.processes p ON p.id = e.process_id
    WHERE e.last_seen < cutoff AND p.unit LIKE 'slurm/%' LIMIT max_rows);
  GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

  DELETE FROM shawk.unix_edges WHERE last_seen < cutoff AND id IN (
    SELECT e.id FROM shawk.unix_edges e JOIN shawk.processes p ON p.id = e.process_id
    WHERE e.last_seen < cutoff AND p.unit LIKE 'slurm/%' LIMIT max_rows);
  GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

  DELETE FROM shawk.listeners WHERE last_seen < cutoff AND ctid IN (
    SELECT l.ctid FROM shawk.listeners l JOIN shawk.processes p ON p.id = l.process_id
    WHERE l.last_seen < cutoff AND p.unit LIKE 'slurm/%' LIMIT max_rows);
  GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

  DELETE FROM shawk.listener_owners WHERE last_seen < cutoff AND ctid IN (
    SELECT o.ctid FROM shawk.listener_owners o JOIN shawk.processes p ON p.id = o.process_id
    WHERE o.last_seen < cutoff AND p.unit LIKE 'slurm/%' LIMIT max_rows);
  GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

  DELETE FROM shawk.unix_listeners WHERE last_seen < cutoff AND ctid IN (
    SELECT u.ctid FROM shawk.unix_listeners u JOIN shawk.processes p ON p.id = u.process_id
    WHERE u.last_seen < cutoff AND p.unit LIKE 'slurm/%' LIMIT max_rows);
  GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

  DELETE FROM shawk.processes p WHERE p.last_seen < cutoff AND p.unit LIKE 'slurm/%'
    AND NOT EXISTS (SELECT FROM shawk.edges e WHERE e.process_id = p.id)
    AND NOT EXISTS (SELECT FROM shawk.unix_edges e WHERE e.process_id = p.id)
    AND NOT EXISTS (SELECT FROM shawk.listeners l WHERE l.process_id = p.id)
    AND NOT EXISTS (SELECT FROM shawk.listener_owners o WHERE o.process_id = p.id)
    AND NOT EXISTS (SELECT FROM shawk.unix_listeners u WHERE u.process_id = p.id)
    AND p.id IN (
      SELECT p2.id FROM shawk.processes p2
      WHERE p2.last_seen < cutoff AND p2.unit LIKE 'slurm/%'
        AND NOT EXISTS (SELECT FROM shawk.edges e WHERE e.process_id = p2.id)
        AND NOT EXISTS (SELECT FROM shawk.unix_edges e WHERE e.process_id = p2.id)
        AND NOT EXISTS (SELECT FROM shawk.listeners l WHERE l.process_id = p2.id)
        AND NOT EXISTS (SELECT FROM shawk.listener_owners o WHERE o.process_id = p2.id)
        AND NOT EXISTS (SELECT FROM shawk.unix_listeners u WHERE u.process_id = p2.id)
      LIMIT max_rows);
  GET DIAGNOSTICS n = ROW_COUNT; total := total + n;

  RETURN total;
END
$$;
