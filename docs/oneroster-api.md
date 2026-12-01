# OneRoster REST API

Chalk exposes a read-only OneRoster 1.1 REST API at `/api/oneroster/v1p1/`.

## Base URL

```
http://localhost:8080/api/oneroster/v1p1
```

## Endpoints

### Users

```
GET /api/oneroster/v1p1/users
GET /api/oneroster/v1p1/users/{sourcedId}
```

**List response:**
```json
{
  "users": [
    {
      "sourcedId": "user-001",
      "status": "active",
      "dateLastModified": "2025-01-15T12:00:00Z",
      "username": "jdoe",
      "userIds": [],
      "enabledUser": "true",
      "givenName": "John",
      "familyName": "Doe",
      "role": "student",
      "email": "jdoe@example.com",
      "agents": [],
      "orgs": [
        {
          "href": "https://chalk.example.org/api/oneroster/v1p1/orgs/org-001",
          "sourcedId": "org-001",
          "type": "org"
        }
      ],
      "grades": ["09"]
    }
  ]
}
```

This is the default, standard [wire format](#wire-format). With
`legacy_format = true` the same user is served as
`"enabledUser": true` and `"orgs": ["org-001"]`.

**Single response:**
```json
{
  "user": { ... }
}
```

### Orgs

```
GET /api/oneroster/v1p1/orgs
GET /api/oneroster/v1p1/orgs/{sourcedId}
```

### Courses

```
GET /api/oneroster/v1p1/courses
GET /api/oneroster/v1p1/courses/{sourcedId}
```

### Classes

```
GET /api/oneroster/v1p1/classes
GET /api/oneroster/v1p1/classes/{sourcedId}
```

### Enrollments

```
GET /api/oneroster/v1p1/enrollments
GET /api/oneroster/v1p1/enrollments/{sourcedId}
```

### Academic Sessions

```
GET /api/oneroster/v1p1/academicSessions
GET /api/oneroster/v1p1/academicSessions/{sourcedId}
```

### Demographics

```
GET /api/oneroster/v1p1/demographics
GET /api/oneroster/v1p1/demographics/{sourcedId}
```

## Response Format

All responses follow the OneRoster 1.1 JSON binding:

- **Collection endpoints** return `{ "<collection>": [...] }`: `orgs`,
  `academicSessions`, `users`, `courses`, `classes`, `enrollments`,
  `demographics`
- **Single endpoints** return `{ "<entity>": {...} }`: `org`,
  `academicSession`, `user`, `course`, `class`, `enrollment`, `demographics`
- **Not found** returns HTTP 404 with `{ "error": "<entity> with sourcedId '<id>' not found" }`

## Wire format

From **1.48.0**, Chalk serves the OneRoster 1.1 JSON binding by default.
One setting, `[oneroster_api] legacy_format`, switches every endpoint back to
the shape Chalk served in **1.47 and earlier**.

| | Standard (default) | Legacy (`legacy_format = true`) |
|---|---|---|
| A reference | GUIDRef object: `{"href": .., "sourcedId": .., "type": ..}` | The bare sourcedId: `"s1"` |
| A list of references | A list of GUIDRefs | A list of sourcedIds |
| A boolean | The string `"true"` or `"false"` | A JSON boolean |
| `Link` header URLs | Absolute under `chalk.public_url` when it is set, like the hrefs; root-relative otherwise | Root-relative, always (as 1.47) |
| Everything else | Identical in both formats | |

### Standard (OneRoster 1.1)

An enrollment, as `GET /api/oneroster/v1p1/enrollments/e1` returns it:

```json
{
  "enrollment": {
    "sourcedId": "e1",
    "status": "active",
    "dateLastModified": "2025-01-15T12:00:00Z",
    "user":   {"href": "https://chalk.example.org/api/oneroster/v1p1/users/u1",   "sourcedId": "u1", "type": "user"},
    "class":  {"href": "https://chalk.example.org/api/oneroster/v1p1/classes/c1", "sourcedId": "c1", "type": "class"},
    "school": {"href": "https://chalk.example.org/api/oneroster/v1p1/orgs/s1",    "sourcedId": "s1", "type": "org"},
    "role": "student",
    "primary": "true",
    "beginDate": "2025-08-01"
  }
}
```

The reference fields, and the GUIDRef `type` each carries:

| Entity | Field | `type` |
|---|---|---|
| org | `parent`, `children` (list) | `org` |
| academicSession | `parent`, `children` (list) | `academicSession` |
| course | `schoolYear` | `academicSession` |
| course | `org` | `org` |
| class | `course` | `course` |
| class | `school` | `org` |
| class | `terms` (list) | `academicSession` |
| user | `agents` (list) | `user` |
| user | `orgs` (list) | `org` |
| enrollment | `user` | `user` |
| enrollment | `class` | `class` |
| enrollment | `school` | `org` |

The boolean fields are `user.enabledUser`, `enrollment.primary`, and the
demographics race and ethnicity flags (`americanIndianOrAlaskaNative`,
`asian`, `blackOrAfricanAmerican`, `nativeHawaiianOrOtherPacificIslander`,
`white`, `demographicRaceTwoOrMoreRaces`, `hispanicOrLatinoEthnicity`).

**`href`** is the URL that reads the referenced entity from this API:
`<base>/api/oneroster/v1p1/<collection>/<sourcedId>`, the sourcedId
percent-encoded. `<base>` is `chalk.public_url` when it is set, so hrefs are
absolute URLs. Without `public_url` Chalk does not guess its own host from the
request, and hrefs are root-relative (`/api/oneroster/v1p1/orgs/s1`), resolved
against the URL you called. Set `public_url` if your integration needs
absolute hrefs.

The `Link` header's URLs use the same base as the hrefs, so with
`public_url = "https://chalk.example.org"` a page's next link is
`<https://chalk.example.org/api/oneroster/v1p1/users?limit=100&offset=100>; rel="next"`,
and without it `</api/oneroster/v1p1/users?limit=100&offset=100>; rel="next"`.

### Legacy (Chalk 1.47 and earlier)

The same enrollment with `legacy_format = true`, byte for byte what Chalk
1.47 served. The `Link` header is 1.47's too: root-relative even when
`public_url` is set.

```json
{
  "enrollment": {
    "sourcedId": "e1",
    "status": "active",
    "dateLastModified": "2025-01-15T12:00:00Z",
    "user": "u1",
    "class": "c1",
    "school": "s1",
    "role": "student",
    "primary": true,
    "beginDate": "2025-08-01"
  }
}
```

```toml
[oneroster_api]
legacy_format = true
```

The setting is read when `chalk serve` starts, so changing it takes a
restart. Any other key in `[oneroster_api]` refuses to load, so a typo cannot
silently pick the other format.

### Upgrading to 1.48.0 from 1.47 or earlier

From 1.48.0 the standard format is the default. **A client built against
Chalk 1.47 or earlier should set `legacy_format = true`** until it is
updated; nothing else changes for it. An integration built
against the OneRoster 1.1 specification, or one that already reads
PowerSchool, Infinite Campus or Skyward, now works unchanged. An integration
written against Chalk's earlier output, one that reads `"school": "s1"` or
`"enabledUser": true`, needs one of:

1. **Update the integration** to read `sourcedId` from each reference object
   and to compare booleans with the strings `"true"`/`"false"`. Accepting
   both shapes for a while makes the switch safe in either order.
2. **Keep the old shape** with `legacy_format = true` in `[oneroster_api]`,
   and plan the update.

Filters keep working unchanged (below). `X-Total-Count` is the same in both
formats. With `public_url` set, the standard format's `Link` URLs become
absolute; a client that joins them onto its own base URL should use them as
they are (or set `legacy_format = true`, which keeps them root-relative).

## Filtering, sorting and field selection

List endpoints accept the OneRoster 1.1 query parameters `filter`, `sort`,
`orderBy` and `fields`. Filters and sorts read every row in the **standard**
shape whichever format is served, so a query selects the same rows in both:

- A reference compares as its sourcedId: `filter=school='s1'` and
  `filter=school.sourcedId='s1'` are the same filter. `sort=school` orders by
  the school's sourcedId.
- A boolean compares as its string: `filter=enabledUser='true'` (or
  `enabledUser=true`).
- A path through a list asks about each element: `filter=orgs='s1'` or
  `filter=orgs.sourcedId='s1'` selects users with s1 among their orgs, and
  `grades='09'` users in grade 09. `!=` asks that no element equals the value.
- A field the entity does not have matches nothing, `!=` included. A filter
  that does not parse is a `400`, not an empty page.
- `fields=school,primary` keeps those fields (and always `sourcedId`) in the
  format served.

## Authentication

The API requires an `Authorization: Bearer <token>` header on every request. Admins mint `chk_` API tokens for this API. Tokens may include an optional scope; tokens created by the console currently use `scope: None`, which grants access across the tenant.

## Content Type

All responses use `application/json` with UTF-8 encoding.
