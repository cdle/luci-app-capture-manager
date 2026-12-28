# Migrating the existing capture-manager deployment

The plugin keeps policy and history in its own dedicated database (SQLite by
default, or an external PostgreSQL database). It never writes to the old
service's database. The migration tool only converts normalized JSON exports;
it does not read credentials or production identifiers.

## 1. Take a recoverable backup

1. Back up the old service's configuration and PostgreSQL database using your
   normal encrypted backup procedure. Keep that backup outside this repository.
2. Record the current old service unit, firewall rule handles and reverse proxy
   configuration, but do not copy credentials or private hostnames into source
   control or this report.
3. Perform the migration in a maintenance window so policy edits cannot race
   the export.

## 2. Export the old rows as reviewed JSON

Export only policy and, if wanted, history. Adapt table/column names to the
old private service; for example, run equivalent `psql ... -c "COPY (SELECT
json_agg(row_to_json(t)) FROM ...) TO STDOUT"` queries and rename fields into
the normalized format below. Never export tokens, passwords, wallet material
or cookies.

- `devices.json`: `id`, `name`, optional `note`, `macs`, `domains`, `enabled`.
  Each MAC is a unicast MAC; domains are exact names or `*.example.com`
  patterns. Old CIDR-only rules are intentionally not migrated because this
  plugin captures explicit domains only; add domains before re-enabling those
  devices.
- `scripts.json`: `id`, `name`, `code`, `device_ids`, `domains`, `enabled`.
  Scripts execute with the documented `$httpClient`, `$persistentStore`,
  `$notification`, `log`, `$done` and `flow` APIs; remove any old host-specific
  `report()` helper and replace it with a normal `$httpClient` callback.
- `flows.json` (optional): `id`, `device_id`, `host`, `created_at` (epoch ms
  or RFC3339), `method`, `path`, `status`, request/response headers and bodies,
  `fixture`, `decrypted`.
- `script_runs.json` and `script_store.json` (optional): the corresponding
  fields shown by the example importer (`id`, `script_id`, `flow_id`, `ok`, `result`,
  optional `error`, `created_at`; `script_id`, `key`, `value`). The destination
  must have the `script_runs.error` column. Older exports without `error` use
  an empty string and keep their original `result`.
- Example files with placeholders are in `tools/migrate/examples/`.

Review every exported file before import. Keep `flows`/`script_runs` history
optional: policy migration is sufficient to restore interception behavior.

## 3. Prepare the destination and generate SQL

Stop `capture-manager` while importing. Start it once against a fresh empty
database so it creates the tables, then stop it again. Destination database
must be dedicated and empty.

```sh
# PostgreSQL destination: create an empty dedicated database first.
node tools/migrate/import.mjs --engine postgres \
  --devices /secure/export/devices.json \
  --scripts /secure/export/scripts.json \
  --flows /secure/export/flows.json \
  --runs /secure/export/script_runs.json \
  --store /secure/export/script_store.json \
  > /secure/export/import.sql
# Inspect import.sql, then:
psql "$DESTINATION_DSN" -v ON_ERROR_STOP=1 -f /secure/export/import.sql
```

For SQLite:

```sh
node tools/migrate/import.mjs --engine sqlite \
  --devices /secure/export/devices.json \
  --scripts /secure/export/scripts.json \
  > /secure/export/import.sql
sqlite3 /var/lib/capture-manager/capture.sqlite < /secure/export/import.sql
```

The importer validates IDs, array shapes, timestamps and script size. It
preserves IDs, updates existing rows on conflict, and resets PostgreSQL
sequences after explicit IDs. Review its warnings (for example, a script that
references a missing device) before applying the SQL. Delete temporary export
and SQL files after the cutover.

## 4. Validate before switching traffic

1. Start the plugin with `capture_enabled=0` and `enabled=1`. Check status,
   devices, domains, scripts and history through LuCI and MCP.
2. Enable capture for one test device first. Confirm its selected domain is
   decrypted into `flows` while a non-selected domain passes through unchanged.
3. Remove the old service's DNAT rules only after the new service is healthy.
   The plugin owns only the `inet capture_manager` nft table; it never flushes
   other firewall tables.
4. Enable capture for the remaining devices, then monitor errors and retention.

## 5. Rollback

Keep the old service package/config and database backup intact until the new
deployment has been stable.

1. Set `capture_enabled=0` and disable the plugin, or stop it:
   `uci set capture-manager.main.enabled=0; uci commit capture-manager;
   /etc/init.d/capture-manager stop`. Stopping first removes the plugin-owned
   nft table and restores `route_localnet`; accepted proxy connections drain.
2. Re-enable the old capture service and its existing DNAT configuration.
3. If policy data must be restored, restore the old database backup; the
   migration tool never modified it.
4. Uninstalling the plugin removes its runtime/log data and nft table. It keeps
   `/etc/config/capture-manager`, its captured database and `/etc/capture-manager`
   CA intentionally; remove those explicitly only after confirming rollback is
   no longer needed.

If any step fails validation, stop before removing the old service. Do not run
the old and new DNAT rules for the same MAC concurrently.
