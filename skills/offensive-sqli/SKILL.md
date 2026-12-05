---
name: offensive-sqli
description: "Defensive skill for preventing, reviewing, and detecting SQL injection in application code and database platforms. Covers trust boundaries and string-concatenated queries, source-to-sink code review across Java/JDBC, Python DB-API, Node.js pg/mysql2, and PHP PDO, parameterization and prepared statements, safe handling of dynamic identifiers, ORM pitfalls (Sequelize, Prisma, Knex, HQL), NoSQL/GraphQL/Cypher operator injection, database least privilege and hardening, WAF as defense-in-depth only, benign control verification, and detection and monitoring. Use when performing secure code review, remediation, hardening, or authorized defensive testing of database-backed applications."
---

# SQL Injection — Secure Development and Defensive Testing

This skill teaches how SQL injection is introduced, how to find it in code before it
ships, how to fix it, how to harden the database tier behind it, and how to detect
attempts at runtime. It is written for defenders: developers, code reviewers, security
engineers, SOC analysts, and authorized assessors working on systems they own.

## Authorization and Scope

- Only test systems you own or have **written authorization** to assess.
- Agree a **defined scope** (hosts, endpoints, parameters, environments) and **rules
  of engagement** before any request that is not part of normal use.
- Respect applicable law and contractual obligations; testing without authorization
  may be unlawful even when the intent is defensive.
- Prefer non-production environments. Production verification must be explicitly
  approved and limited to benign, non-destructive checks (see **Safe Verification**).
- Never test third-party systems, shared infrastructure, or hosted services outside
  your own tenancy, even indirectly through a target application.

## Why SQL Injection Happens

SQL injection is a **trust-boundary failure**. The application treats untrusted input
as part of the query's structure instead of as data. The root causes are consistent:

- **String-concatenated queries.** Input is joined into SQL text, so quotes,
  operators, and comments change the statement's meaning.
- **Implicit type coercion.** A numeric-looking parameter is accepted as a string and
  concatenated without validation.
- **Dynamic identifiers.** Table, column, sort, and direction values are inserted
  directly because placeholders cannot represent identifiers.
- **Unsafe ORM escape hatches.** Functions that accept raw SQL fragments re-open the
  same gap that the ORM otherwise closes.
- **Stored (second-order) injection.** Data is sanitized on the way in but
  concatenated into a later query after being read back from the database.

The fix is architectural, not cosmetic: keep query text constant and pass values as
bound parameters. Escaping and blocklists are fragile substitutes.

## Source-to-Sink Code Review

Trace **untrusted sources** to **SQL sinks**. A source is any value an attacker can
influence; a sink is any call that builds or executes SQL.

Representative sources:

- Query-string and form parameters, path segments, cookies.
- HTTP headers (`User-Agent`, `X-Forwarded-For`, custom headers).
- JSON and XML request bodies, multipart fields.
- GraphQL arguments and variables, including nested input objects.
- WebSocket message payloads and RPC/queue message bodies.

Representative sinks: `Statement.execute*`, `Cursor.execute`, `Pool.query`,
`connection.query/execute`, `PDO::query/exec`, `createQuery`/`createNativeQuery`,
`sequelize.query`, `$queryRawUnsafe`, `$executeRawUnsafe`, and any helper that
receives a raw SQL string.

### Review patterns to search for

Use grep/AST searches to shortlist review targets, then confirm by reading the data
flow. Useful starting points:

- Concatenation near SQL keywords: `execute`, `query`, `SELECT`, `INSERT`,
  `UPDATE`, `DELETE`, `ORDER BY`, `WHERE`, adjacent to `+`, `.`, `%`, `${`, or `f"`.
- Template literals and f-strings that embed variables: `` `...${`, `f"...{`,
  `%s" %`, `.format(`.
- Raw-fragment APIs: `literal(`, `$queryRawUnsafe`, `$executeRawUnsafe`,
  `createQuery(`, `createNativeQuery(`, `whereRaw(`, `raw(`.
- Dynamic identifier assembly: variables placed after `ORDER BY`, `FROM`, or used as
  column names.

Searching is a hint, not proof. Confirm whether the value is reachable from a source
and whether it is bound at the sink.

### Vulnerable and fixed pairs

**Java / JDBC**

```java
// VULNERABLE — request data concatenated into SQL text
String sql = "SELECT id, email FROM users WHERE email = '" + req.getParameter("email") + "'";
Statement st = conn.createStatement();
ResultSet rs = st.executeQuery(sql);
```

```java
// FIXED — constant SQL text, value bound as a parameter
String sql = "SELECT id, email FROM users WHERE email = ?";
try (PreparedStatement ps = conn.prepareStatement(sql)) {
    ps.setString(1, req.getParameter("email"));
    try (ResultSet rs = ps.executeQuery()) {
        // consume result set
    }
}
```

**Python (DB-API)**

```python
# VULNERABLE — formatting builds the query string
cur.execute("SELECT id, email FROM users WHERE email = '%s'" % email)
```

```python
# FIXED — driver binds the value; SQL text stays constant
cur.execute("SELECT id, email FROM users WHERE email = %s", (email,))
```

Placeholder style varies by driver (`%s`, `?`, `:name`), but the value must always be
passed as a separate parameter argument, never interpolated into the string.

**Node.js (pg / mysql2)**

```js
// VULNERABLE — template literal interpolation
const { rows } = await pool.query(`SELECT id, email FROM users WHERE email = '${email}'`);
```

```js
// FIXED — parameterized query with positional placeholders (pg)
const { rows } = await pool.query('SELECT id, email FROM users WHERE email = $1', [email]);

// FIXED — mysql2 uses ? placeholders with a values array
const [rows] = await pool.execute('SELECT id, email FROM users WHERE email = ?', [email]);
```

**PHP (PDO)**

```php
<?php
// VULNERABLE — concatenation into the query string
$stmt = $pdo->query("SELECT id, email FROM users WHERE email = '" . $_GET['email'] . "'");
```

```php
<?php
// FIXED — prepared statement with a bound parameter
$stmt = $pdo->prepare('SELECT id, email FROM users WHERE email = :email');
$stmt->execute([':email' => $_GET['email']]);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
```

Where supported, prefer server-side prepared statements (for PDO, set
`PDO::ATTR_EMULATE_PREPARES => false`) so the statement is parsed by the database
rather than the client driver.

## Dynamic Identifiers

Placeholders bind **values**, never identifiers. When sort columns, table names, or
directions come from the request, map them through a closed allowlist and reject
anything else. This is safe because the final token comes from a fixed set the
developer controls, not from user text.

```python
# Allowlist mapping — the identifier is selected, not interpolated from input
SORT_COLUMNS = {
    "created": "created_at",
    "email": "email",
    "name": "last_name",
}
SORT_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}

column = SORT_COLUMNS.get(request.args.get("sort"), "created_at")
direction = SORT_DIRECTIONS.get(request.args.get("dir"), "ASC")

sql = f"SELECT id, email FROM users ORDER BY {column} {direction} LIMIT 100"
```

Rules for reviewers:

- Reject unknown values or fall back to a safe default; do not pass them through.
- Quote identifiers with the database's own identifier-quoting function only after the
  allowlist check, as defense-in-depth for reserved words.
- Never accept a raw `ORDER BY` clause, table name, or `WHERE` fragment from input.

## ORM Safety

ORMs reduce injection risk when used as intended. The danger is the escape hatch that
accepts raw SQL. Keep query text constant and pass values through the ORM's binding
mechanism.

**Sequelize — use replacements instead of interpolation**

```js
await sequelize.query('SELECT id, email FROM users WHERE email = :email', {
  replacements: { email },
  type: QueryTypes.SELECT,
});
```

`sequelize.literal()` inserts its argument as raw SQL text. Treat it as a code path
that must never receive request data.

**Prisma — tagged template parameterizes; "Unsafe" variants do not**

```js
// Safe: the tagged template escapes values into bound parameters
const users = await prisma.$queryRaw`SELECT id, email FROM users WHERE email = ${email}`;
```

`$queryRawUnsafe` and `$executeRawUnsafe` accept a plain string and perform no
automatic parameterization; a raw string built from input is injectable. Use the
tagged-template form, or pass a parameters array to the safe APIs.

**Knex — bind values, allowlist identifiers**

```js
knex('users').where('email', email);            // column from code, value bound
knex('users').whereRaw('email = ?', [email]);   // explicit bound placeholder
```

`whereRaw`/`raw` are safe only when the SQL text is constant and every value is in the
bindings array. Never concatenate input into the raw string.

**Hibernate / HQL — named parameters**

```java
// VULNERABLE — string-built HQL
Query<User> bad = session.createQuery("FROM User WHERE name = '" + input + "'", User.class);
```

```java
// FIXED — named parameter, parsed once, value bound
Query<User> q = session.createQuery("FROM User WHERE name = :name", User.class);
q.setParameter("name", input);
List<User> users = q.getResultList();
```

String-built HQL is not merely an injection risk; it also defeats query-plan caching
and can poison cached plans when the generated text varies.

### Known unsafe patterns to audit for

The following are historical unsafe patterns and associated advisories. Treat the
"unsafe pattern" column as a review checklist, not as an exploit recipe, and apply the
fix in the final column.

| Component | Advisory / issue | Unsafe pattern to audit | Correct fix |
|-----------|------------------|-------------------------|-------------|
| Sequelize | CVE-2023-22578 | `sequelize.literal(...)` built from request data | Use `replacements`; restrict `literal` to trusted constants |
| TypeORM (<0.3.12) | findOne injection | `repository.findOne({ where: \`id = ${id}\` })` | Use an object `where` clause with bound values |
| Hibernate 6.x | query cache poisoning | string-concatenated HQL passed to `createQuery` | Named parameters with `setParameter` |
| Prisma (<4.11) | raw query | `$executeRawUnsafe` / `$queryRawUnsafe` with interpolation | Tagged-template `$queryRaw` or a parameters array |

Pin ORM versions to patched releases, and re-review any raw-query call sites after
upgrades.

## Database Hardening

Reduce the impact of any application flaw with least privilege and a restrained
feature surface.

- **Least-privilege accounts.** Application accounts get only the DML they need on
  the objects they need. No `DBA`, no `sysadmin`, no schema-owner role for runtime.
  Grant `EXECUTE` only on required procedures.
- **Separate reporting accounts.** Read-only reporting and analytics use distinct
  credentials with `SELECT` on specific views, not the runtime account.
- **Disable dangerous features.** Turn off or restrict features not required by the
  application: MSSQL `xp_cmdshell` and OS/registry procedures, MySQL `FILE` privilege
  and `LOCAL INFILE`, PostgreSQL `COPY ... PROGRAM` and untrusted procedural
  languages, Oracle Java/OS extensions and `DBMS_*` packages used for file or command
  access. Remove public execute grants on such packages.
- **Constrain outbound and filesystem access.** The database host should not reach the
  internet or cloud metadata endpoints, and the engine should run with a minimal
  filesystem footprint.
- **Non-leaking error handling.** Return generic errors to clients; log details
  server-side. Disable verbose engine errors and stack traces in production so schema,
  query text, and version details are not disclosed.
- **Connection-string and secret hygiene.** Keep credentials in a secret manager, not
  in source or logs. Use TLS to the database, rotate credentials, and never expose
  connection strings to the client tier.

## NoSQL, GraphQL, and Cypher Injection

The same trust-boundary mistake appears in non-relational stores and graph databases.
Defend by validating shapes, not by filtering strings.

- **Operator injection (MongoDB and similar).** Drivers interpret object-valued
  parameters as query operators. If a login handler passes a parsed request body
  straight into a filter, a caller can supply an object where a string is expected.
  Defenses: reject non-string values for scalar fields, validate request bodies
  against a strict schema, never pass a raw request object as a query filter, and
  allowlist filterable fields. Prefer explicit equality (`$eq`) over pass-through.
- **GraphQL.** Enforce input types and validate variables before they reach a
  resolver. Resolvers should use parameterized data access, not build SQL or filters
  by concatenation. Apply query depth/complexity limits as a separate availability
  control.
- **Cypher (Neo4j).** Use driver parameters rather than string concatenation for
  property values. Node labels, relationship types, and property names cannot be
  parameterized in all positions; resolve them through a server-side allowlist of
  permitted labels/types. Keep the engine patched, since privilege-handling flaws in
  older releases have been disclosed.

## WAF as Defense-in-Depth Only

A web application firewall is a detection and friction layer, not a primary control.
Determined input can be encoded or shaped to avoid signature matches, and WAF rules
cannot understand your application's intended query structure. Treat a WAF as one
signal among many:

- Never accept "the WAF blocks SQLi" as a substitute for parameterized queries.
- Log and alert on WAF rule matches, but do not silently drop without visibility.
- Keep rules current and review false positives so legitimate traffic is not blocked.
- Test the underlying application control directly (see **Safe Verification**).

## Safe Verification

An authorized team can confirm that query handling is parameterized and that detection
works without extracting data, altering schema, or touching files or the OS.

Benign procedure (staging environment, test account, approved scope):

1. Select a single test parameter that reaches a query.
2. Submit the value `'` (a single quote) once.
3. Confirm the response is a **generic error** that does not reveal SQL text, table or
   column names, or engine version.
4. Confirm a **logged event** or detection alert fired for the request.

Explicitly forbidden, even with authorization for the application: data extraction,
schema dumping, file read/write, command execution, denial-of-service conditions, and
testing any third-party or shared system.

**What a good proof looks like:** a request ID, the generic client-facing error, and a
matching detection alert in the logs — with no rows, schema, credentials, or files
returned. That triad demonstrates the control and the monitoring without touching
data.

## Detection and Monitoring

Detection complements prevention. Alert on patterns, error rates, and database audit
events, and tune to your traffic.

**Splunk (web access logs):**

```spl
index=web sourcetype=access_combined
| regex _raw="(%27)|(\')|(--)|(%3D|=)[^\n]*((%27)|(\')|(--)|(%3D))"
| eval suspected_sqli=if(match(_raw,"(?i)(union|select|insert|update|delete|drop|alter|exec)"),"high","low")
| where suspected_sqli="high"
| table _time, src_ip, uri, user_agent, status
```

**AWS CloudWatch Logs Insights (RDS / application logs):**

```
fields @timestamp, @message
| filter @message like /(?i)(UNION|SELECT.*FROM|INSERT INTO|UPDATE.*SET|DELETE FROM)/
| filter @message like /(%27|'|--|\/\*)/
| stats count() by bin(5m)
```

Additional signals:

- **Database audit logs.** Enable engine auditing (e.g., `pgaudit`, MySQL audit
  plugin, SQL Server audit) and alert on syntax errors, permission failures, and
  statements from application accounts against unexpected objects.
- **Error-rate alerts.** A spike in SQL syntax errors from one client or endpoint is a
  strong indicator of probing.
- **Authentication anomalies.** Repeated login failures with structured or
  operator-shaped payloads.
- **Tuning.** Baseline normal traffic, suppress known scanners and synthetic health
  checks, and review alert volume regularly to keep signal quality high. Correlate web
  logs with database logs by request ID where available.

## Remediation Checklist

- [ ] Replace all concatenated and interpolated SQL with bound parameters.
- [ ] Use prepared statements or the ORM's binding API at every sink.
- [ ] Resolve dynamic identifiers (table, column, sort, direction) via allowlists.
- [ ] Remove or constrain `literal`, `$queryRawUnsafe`, `$executeRawUnsafe`,
      `whereRaw`, and string-built HQL to trusted, constant input.
- [ ] Validate request shapes; reject object-valued scalars for NoSQL and GraphQL.
- [ ] Enforce least-privilege database accounts and separate reporting credentials.
- [ ] Disable unneeded dangerous engine features and public execute grants.
- [ ] Return generic errors; log details server-side only.
- [ ] Store connection strings and credentials in a secret manager with TLS.
- [ ] Deploy and tune detection queries and database audit alerts.
- [ ] Add regression tests that assert parameterized behavior for high-risk endpoints.

## References

- OWASP ASVS v5.3.4 — data query and parameterization requirements.
- PCI DSS 4.0 Requirement 6.2.4 — protection against injection attacks.
- CWE-89 — Improper Neutralization of Special Elements used in an SQL Command.
- OWASP SQL Injection Prevention Cheat Sheet.
- MITRE ATT&CK T1190 — Exploit Public-Facing Application.
- Vendor hardening guides for the database engines in use.
