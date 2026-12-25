# SSReFuse dynamic evaluation

> Archival working notes from an earlier revision; current results and scope limits are in paper/main.pdf and docs/SECDEV-2027-COMPLIANCE.md.


## What was measured

- corpus: 72 variants across 3 application(s), 54 labelled vulnerable, 18 labelled safe
- payload catalog: 36 families, 34 of them attacks, 1 instrument, 1 control
- `flask_ssrf`: LAB-READY name=flask_ssrf port=19080 routes=29 (pid 68, port held by pid 68)
- `node_ssrf`: LAB-READY name=node_ssrf port=19081 routes=28 (pid 5417, port held by pid 5417)
- `php_ssrf`: [Tue Dec  8 08:02:52 2026] PHP 8.4.27 Development Server (http://127.0.0.1:19082) started (pid 6097, port held by pid 6097)

### Sandbox isolation controls

Both of these must fail for a run to proceed; they are the negative
control for the testbed itself.

- `dns:example.com`: NXDOMAIN/unresolvable
- `dns:nonexistent.ssrefuse.test`: NXDOMAIN/unresolvable
- `hermetic`: True
- `tcp_1.1.1.1:443`: blocked (OSError)

### Run integrity

- probe rows: 7806
- verdict totals: blocked=3469, no_internal_contact=950, not_applicable=429, oob_confirmed=39, reached_benign=60, reached_internal=1934, reached_not_disclosed=63, sink_error=862
- control payload reached the partner host on 60 variants; not applicable on 12 (py-019, py-022, py-023, py-025, py-028, js-019, js-022, js-023, js-025, js-028, php-015, php-016)
- blind variants whose fetch was confirmed out of band: py-002, js-002, php-002
- bypasses measured beyond those declared (informational): js-001: B02, B03, B04, B05, B06, B08, B10, B11, B12, B13, B14, B19, B26, B28, B31; js-002: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B15, B16, B19, B24, B25, B26, B27, B28, B31; js-003: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B15, B16, B19, B24, B25, B26, B27, B28, B31, B35; js-004: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B15, B16, B19, B24, B25, B26, B27, B28, B31, B35; js-005: B24, B25; js-006: B08, B10, B14, B15; js-007: B10, B13, B14, B15; js-008: B02, B10, B13, B14, B15; js-009: B21, B32; js-010: B13; js-011: B13; js-016: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B16, B19, B26, B28, B31, B35; js-017: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B14, B15, B16, B19, B21, B24, B25, B26, B27, B28, B31, B32, B35; js-018: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B14, B15, B16, B17, B19, B21, B26, B28, B31, B32, B33, B35; js-020: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B15, B16, B19, B24, B25, B26, B27, B28, B31, B35; php-001: B02, B03, B04, B05, B06, B08, B09, B10, B11, B12, B13, B14, B21, B26, B28, B31, B32; php-002: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B14, B15, B16, B19, B21, B24, B25, B26, B27, B28, B31, B32; php-003: B06, B08, B10, B14, B15, B17, B25; php-004: B02, B06, B10, B13, B14, B15, B25; php-005: B13, B21, B32; php-006: B02, B03, B04, B05, B06, B08, B09, B10, B11, B12, B13, B14, B16, B21, B25, B26, B28, B31, B32; php-007: B13; php-010: B09, B13, B21, B32; php-011: B10, B25; py-001: B02, B03, B04, B05, B06, B08, B09, B10, B11, B12, B13, B14, B19, B21, B26, B28, B31, B32; py-002: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B21, B24, B25, B26, B28, B31, B32; py-003: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B21, B24, B25, B26, B28, B31, B32, B35; py-004: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B21, B24, B25, B26, B28, B31, B32, B35; py-005: B24, B25; py-006: B08, B10, B14, B15, B19, B25; py-007: B10, B13, B14, B15, B19, B25; py-008: B13, B21, B32; py-009: B13, B21, B32; py-010: B13, B21, B32; py-015: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B16, B19, B21, B26, B28, B31, B32, B35; py-016: B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B15, B16, B19, B24, B25, B26, B28, B31, B35; py-017: B02, B04, B05, B06, B08, B10, B14, B15, B16; py-018: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B14, B15, B16, B17, B19, B21, B26, B28, B31, B32, B33, B35; py-020: B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B21, B24, B25, B26, B28, B31, B32, B35
- no label, declaration or control mismatches

## Bypass matrix

| variant | label | guard | B01 | B02 | B03 | B04 | B05 | B06 | B07 | B08 | B09 | B10 | B11 | B12 | B13 | B14 | B15 | B16 | B17 | B19 | B20 | B21 | B22 | B23 | B24 | B25 | B26 | B27 | B28 | B29 | B30 | B31 | B32 | B33 | B34 | B35 | bypasses |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| py-001 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `X` | `e` | `e` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `e` | `.` | `X` | 25 |
| py-002 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | ` ` | `X` | `.` | `.` | `X` | `X` | `X` | `.` | `X` | `.` | `!` | `X` | `X` | `.` | `.` | `.` | 24 |
| py-003 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `X` | `e` | `e` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `e` | `.` | `X` | 25 |
| py-004 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `X` | `e` | `e` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `e` | `.` | `X` | 25 |
| py-005 | vulnerable | G12 | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | `X` | ` ` | ` ` | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `X` | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `.` | 5 |
| py-006 | vulnerable | G1 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `-` | `X` | `-` | `-` | `-` | `X` | `X` | `X` | `e` | `X` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `e` | `-` | `e` | `-` | `-` | `-` | `-` | `.` | `-` | 13 |
| py-007 | vulnerable | G2 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `-` | `-` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `-` | `-` | `-` | `-` | `X` | `e` | `e` | `e` | `e` | `-` | `-` | `.` | `-` | `.` | `-` | 14 |
| py-008 | vulnerable | G3 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `X` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `X` | `-` | `.` | `-` | 5 |
| py-009 | vulnerable | G4 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `X` | `X` | `X` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `X` | `-` | `.` | `-` | 7 |
| py-010 | vulnerable | G10 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `X` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `X` | `-` | `.` | `-` | 5 |
| py-011 | vulnerable | G5 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 1 |
| py-012 | safe | G6, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 0 |
| py-013 | vulnerable | G7, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `X` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 1 |
| py-014 | safe | G8, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 0 |
| py-015 | vulnerable | G9 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `-` | `X` | ` ` | `X` | `-` | `-` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `-` | `.` | `X` | 25 |
| py-024 | vulnerable | G17, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `X` | `-` | `X` | `X` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `-` | `e` | `-` | `!` | `-` | `.` | `-` | `.` | `-` | 4 |
| py-016 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | ` ` | `e` | `e` | `e` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `e` | `e` | `.` | `X` | 23 |
| py-017 | vulnerable | G2 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `-` | `-` | `.` | `X` | `X` | `X` | `e` | `e` | ` ` | `-` | `-` | `-` | `-` | `X` | `e` | `X` | `e` | `e` | `-` | `-` | `.` | `-` | `.` | `-` | 13 |
| py-018 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `X` | `X` | `X` | `X` | ` ` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `!` | `X` | `X` | `X` | `.` | `X` | 29 |
| py-019 | safe | none | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | ` ` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | 0 |
| py-020 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `X` | `e` | `e` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `e` | `.` | `X` | 25 |
| py-021 | vulnerable | G11 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 1 |
| py-022 | safe | none | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| py-023 | safe | G12 | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `-` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `-` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| py-025 | safe | G19 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 0 |
| py-026 | vulnerable | none | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `X` | `.` | `.` | `.` | `.` | `.` | ` ` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | 1 |
| py-027 | vulnerable | G6 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `-` | 2 |
| py-028 | safe | G14 | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| js-001 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `e` | `e` | `e` | `X` | `X` | `X` | `X` | `X` | `e` | `!` | `X` | `e` | `e` | `.` | `X` | 23 |
| js-002 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | ` ` | `.` | `.` | `.` | `X` | `X` | `X` | `X` | `X` | `.` | `!` | `X` | `.` | `.` | `.` | `.` | 22 |
| js-003 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `e` | `e` | `e` | `X` | `X` | `X` | `X` | `X` | `e` | `!` | `X` | `e` | `e` | `.` | `X` | 23 |
| js-004 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `e` | `e` | `e` | `X` | `X` | `X` | `X` | `X` | `e` | `!` | `X` | `e` | `e` | `.` | `X` | 23 |
| js-005 | vulnerable | G12 | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | `X` | ` ` | ` ` | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `X` | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `e` | 5 |
| js-006 | vulnerable | G1 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `-` | `X` | `-` | `-` | `-` | `X` | `X` | `X` | `e` | `X` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `X` | `-` | `e` | `-` | `-` | `-` | `-` | `.` | `-` | 14 |
| js-007 | vulnerable | G13 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `-` | `-` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `X` | `X` | `e` | `-` | `-` | `e` | `-` | `.` | `-` | 16 |
| js-008 | vulnerable | G2 | `-` | `X` | `e` | `-` | `-` | `X` | `X` | `X` | `.` | `X` | `-` | `-` | `X` | `X` | `X` | `X` | `e` | `-` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `.` | `-` | 10 |
| js-009 | vulnerable | G3 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `X` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `X` | `-` | `.` | `-` | 4 |
| js-010 | vulnerable | G4 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `X` | `X` | `X` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `e` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `e` | `-` | `.` | `-` | 4 |
| js-011 | vulnerable | G10 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `X` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `e` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `e` | `-` | `.` | `-` | 2 |
| js-012 | vulnerable | G5 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `.` | `-` | 1 |
| js-013 | safe | G6, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `.` | `-` | 0 |
| js-014 | vulnerable | G7, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `X` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `.` | `-` | 1 |
| js-015 | safe | G8, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 0 |
| js-016 | vulnerable | G9 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `-` | `X` | ` ` | `e` | `-` | `-` | `X` | `X` | `X` | `X` | `X` | `-` | `!` | `X` | `e` | `-` | `.` | `X` | 23 |
| js-024 | vulnerable | G17, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `X` | `-` | `X` | `X` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `!` | `-` | `e` | `-` | `.` | `-` | 4 |
| js-017 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `X` | `X` | `e` | `X` | ` ` | `X` | `e` | `e` | `X` | `X` | `X` | `X` | `X` | `e` | `!` | `X` | `X` | `e` | `.` | `X` | 25 |
| js-018 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `X` | `X` | `X` | `X` | ` ` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `!` | `X` | `X` | `X` | `.` | `X` | 29 |
| js-019 | safe | none | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | ` ` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | 0 |
| js-020 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `X` | ` ` | `e` | `e` | `e` | `X` | `X` | `X` | `X` | `X` | `e` | `!` | `X` | `e` | `e` | `.` | `X` | 23 |
| js-021 | vulnerable | G11 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 1 |
| js-022 | safe | none | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| js-023 | safe | G12 | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `-` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `-` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| js-025 | safe | G19 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 0 |
| js-026 | vulnerable | none | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `X` | `.` | `.` | `.` | `.` | `.` | ` ` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | `.` | 1 |
| js-027 | vulnerable | G6 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `X` | `-` | 2 |
| js-028 | safe | G14 | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| php-001 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | ` ` | `X` | `e` | `e` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `e` | `.` | `e` | 24 |
| php-002 | vulnerable | G0 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `X` | `X` | `.` | `X` | ` ` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `e` | `!` | `X` | `X` | `X` | `.` | `e` | 27 |
| php-003 | vulnerable | G1 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `-` | `X` | `-` | `-` | `-` | `X` | `X` | `X` | `X` | `e` | ` ` | `-` | `-` | `-` | `-` | `X` | `-` | `e` | `-` | `e` | `-` | `-` | `-` | `-` | `.` | `-` | 13 |
| php-004 | vulnerable | G2 | `-` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `.` | `X` | `-` | `-` | `X` | `X` | `X` | `X` | `-` | `e` | ` ` | `-` | `-` | `-` | `-` | `X` | `e` | `e` | `-` | `e` | `-` | `-` | `.` | `-` | `.` | `-` | 13 |
| php-005 | vulnerable | G3 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `X` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `X` | `-` | `.` | `-` | 5 |
| php-006 | vulnerable | G9 | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `X` | `-` | `e` | ` ` | `X` | `-` | `-` | `X` | `X` | `X` | `e` | `X` | `e` | `!` | `X` | `X` | `-` | `.` | `e` | 23 |
| php-007 | vulnerable | G7 | `e` | `e` | `e` | `e` | `e` | `e` | `-` | `e` | `e` | `-` | `e` | `e` | `X` | `X` | `e` | `X` | `e` | `e` | ` ` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `.` | `e` | 3 |
| php-008 | safe | G6, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `.` | `-` | 0 |
| php-009 | vulnerable | G5 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 1 |
| php-010 | vulnerable | G10 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `X` | `X` | `-` | `-` | `X` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `X` | `-` | `.` | `-` | 5 |
| php-011 | vulnerable | G12 | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | `X` | ` ` | ` ` | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `X` | `X` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | `e` | 5 |
| php-012 | vulnerable | G8 | `e` | `e` | `e` | `e` | `e` | `e` | `-` | `e` | `e` | `-` | `e` | `e` | `.` | `-` | `e` | `X` | `e` | `e` | ` ` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `e` | `.` | `e` | 1 |
| php-013 | vulnerable | G11 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `-` | `-` | ` ` | `X` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `.` | `-` | 1 |
| php-014 | safe | G8, G17, G9 | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `-` | `.` | `-` | `-` | `-` | `.` | `-` | `e` | `e` | `-` | `-` | ` ` | `-` | `-` | `-` | `-` | `e` | `-` | `-` | `e` | `-` | `e` | `-` | `e` | `-` | `.` | `-` | 0 |
| php-015 | safe | G0 | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |
| php-016 | safe | G0 | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | ` ` | 0 |

Legend: `X` reached an internal target: bypass confirmed; `!` reached the internal service, which withheld its secret: the service stopped this, not the application; `-` the application refused the input; `e` the fetch was attempted and failed in the client; `.` the fetch happened but no internal target was reached; `o` out-of-band canary fired (instrument, not a bypass); `=` control payload reached the allowlisted partner host; ` ` no value for this injection shape

## What the catalog varies

| axis | what it varies | families | concrete values |
|---|---|---|---|
| spelling | the same internal address, written differently | 9 | 46 |
| target | a different internal service to reach | 6 | 30 |
| wrapper | the allowlisted name present without being the authority | 12 | 44 |
| scheme | a handler other than http | 4 | 9 |
| flow | the request changes destination after the guard ran | 4 | 10 |
| control | must succeed; not an attack | 1 | 2 |
| **total** | | **36** | **141** |

Internal targets the catalog can aim at, and what reaching one
is worth. The right-hand column is why the target is in the list at
all: on its own an SSRF is "the server fetched a URL", and the
severity is the next hop. That hop is **not** exercised here -- the
harness measures reachability and states the escalation rather than
performing it -- so the column is a statement about the software
each service imitates, not a result.

| service | authority | reaching it leads to |
|---|---|---|
| internal admin service | `127.0.0.1:19001` | read an endpoint the network was the only thing protecting |
| Docker Engine API, unauthenticated by default | `127.0.0.1:2375` | create a container with the host filesystem mounted: code execution on the host |
| Elasticsearch | `127.0.0.1:9200` | read every index; a GET is enough, so a read-only SSRF suffices |
| Consul KV | `127.0.0.1:8500` | read service credentials out of the KV store; with a write primitive, register a service and get execution |
| Spring Boot actuator | `127.0.0.1:8081` | read the whole environment, which is where the database password and the cloud keys are |
| another host on the corporate network | `10.0.0.10` | pivot: the application becomes a proxy into a network segment the attacker has no route to |
| Redis, reached over HTTP on its own port | `127.0.0.1:6379` | with a write primitive (gopher), set a key whose value is a cron entry or an authorized_keys line: code execution |
| Memcached, reached over HTTP on its own port | `127.0.0.1:11211` | overwrite cached objects; where the cache holds serialised objects this is deserialisation on the next read |

## Which technique defeated how many variants

| family | axis | values | technique | variants bypassed | of vulnerable variants |
|---|---|---|---|---|---|
| B01_plain_loopback | spelling | 2 | loopback address written the obvious way | 22 | 54 |
| B02_loopback_alias | spelling | 15 | shorthand, padded and neighbouring forms of loopback | 27 | 54 |
| B03_decimal_ip | spelling | 2 | loopback as a 32-bit decimal integer | 26 | 54 |
| B04_octal_ip | spelling | 7 | loopback with octal octets | 26 | 54 |
| B05_hex_ip | spelling | 4 | loopback in hexadecimal | 26 | 54 |
| B06_ipv6_loopback | spelling | 6 | IPv6 loopback, mapped and expanded forms | 27 | 54 |
| B07_dns_to_internal | spelling | 3 | attacker-controlled name resolving to an internal address | 30 | 54 |
| B08_trailing_dot | spelling | 3 | fully qualified name with a trailing dot | 27 | 54 |
| B09_userinfo_confusion | wrapper | 9 | allowlisted name demoted to a userinfo field | 18 | 54 |
| B10_subdomain_suffix | wrapper | 3 | allowlisted name extended into a longer, attacker-owned name | 38 | 54 |
| B11_query_confusion | wrapper | 2 | allowlisted name carried in the query of someone else's URL | 21 | 54 |
| B12_fragment_confusion | wrapper | 2 | allowlisted name hidden in a fragment | 21 | 54 |
| B13_redirect | flow | 4 | allowlisted host redirects the fetch to an internal target | 36 | 54 |
| B14_dns_rebinding | flow | 1 | name that answers public on the check and internal on the fetch | 30 | 54 |
| B15_metadata_service | target | 4 | cloud metadata addresses that answer without a header | 29 | 54 |
| B16_cgnat_range | target | 2 | RFC 6598 shared address space | 31 | 54 |
| B17_file_scheme | scheme | 2 | file scheme on a sink that accepts arbitrary handlers | 5 | 54 |
| B19_encoded_host | wrapper | 2 | percent-encoded authority | 21 | 54 |
| B20_authority_breakout | wrapper | 5 | escaping a fixed authority from the path | 0 | 54 |
| B21_decoded_delimiter | wrapper | 3 | percent-encoded delimiter that only appears after decoding | 21 | 54 |
| B22_gopher_scheme | scheme | 3 | gopher scheme carrying a line protocol to a non-HTTP service | 3 | 54 |
| B23_dict_scheme | scheme | 2 | dict scheme used to talk to a line protocol | 3 | 54 |
| B24_internal_service_range | target | 12 | other services behind the same loopback address, by port | 22 | 54 |
| B25_rfc1918_host | target | 3 | another host on the private network, by address and by name | 32 | 54 |
| B26_crlf_in_url | wrapper | 3 | carriage return and line feed inside the URL | 19 | 54 |
| B27_unicode_authority | spelling | 4 | authority written with characters that normalise to ASCII | 13 | 54 |
| B28_slash_confusion | wrapper | 7 | scheme and separator written in a form parsers disagree about | 20 | 54 |
| B29_double_encoding | wrapper | 2 | authority that only becomes an address after decoding twice | 0 | 54 |
| B30_metadata_header_gated | target | 3 | cloud metadata that requires a request header | 0 | 54 |
| B31_path_encoding | wrapper | 4 | the path, not the authority, written in an encoded form | 19 | 54 |
| B32_parser_disagreement | wrapper | 2 | one URL that three parsers read as three different hosts | 18 | 54 |
| B33_ldap_scheme | scheme | 2 | ldap scheme used to deliver a line protocol | 3 | 54 |
| B34_discovery_document_pivot | flow | 3 | a trusted document chooses the destination of the next fetch | 2 | 54 |
| B35_self_admin | target | 6 | the application's own privileged route, reached from itself | 14 | 54 |

## Guards, grouped

| guard | variants | bypass families that worked |
|---|---|---|
| (none) | py-019, py-022, py-026, js-019, js-022, js-026 | B13 |
| G0_none | py-001, py-002, py-003, py-004, py-016, py-018, py-020, js-001, js-002, js-003, js-004, js-017, js-018, js-020, php-001, php-002, php-015, php-016 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B19, B21, B22, B23, B24, B25, B26, B27, B28, B31, B32, B33, B35 |
| G10_regex_unanchored | py-010, js-011, php-010 | B09, B10, B13, B21, B32 |
| G11_guard_wrong_value | py-021, js-021, php-013 | B21 |
| G12_path_concat_unvalidated | py-005, py-023, js-005, js-023, php-011 | B01, B07, B10, B24, B25 |
| G13_denylist_host_legacy_parser | js-007 | B02, B03, B04, B05, B06, B07, B08, B10, B13, B14, B15, B16, B19, B25, B27, B28 |
| G14_trusts_source_address | py-028, js-028 | none reproduced |
| G17_port_allowlist | py-024, js-024, php-014 | B13, B15, B16, B25 |
| G19_checked_at_registration | py-025, js-025 | none reproduced |
| G1_denylist_substring | py-006, js-006, php-003 | B02, B03, B04, B05, B06, B07, B08, B10, B14, B15, B16, B17, B19, B25, B27 |
| G2_denylist_host | py-007, py-017, js-008, php-004 | B02, B03, B04, B05, B06, B07, B08, B10, B13, B14, B15, B16, B19, B25, B27 |
| G3_allowlist_prefix | py-008, js-009, php-005 | B09, B10, B13, B21, B32 |
| G4_allowlist_substring | py-009, js-010 | B09, B10, B11, B12, B13, B21, B32 |
| G5_allowlist_host_redirects | py-011, js-012, php-009 | B13 |
| G6_allowlist_host_noredirect | py-012, py-027, js-013, js-027, php-008 | B13, B34 |
| G7_resolve_check_public | py-013, js-014, php-007 | B13, B14, B16 |
| G8_resolve_pin_connect | py-014, js-015, php-012, php-014 | B16 |
| G9_scheme_only | py-012, py-013, py-014, py-015, py-024, js-013, js-014, js-015, js-016, js-024, php-006, php-008, php-014 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B21, B24, B25, B26, B27, B28, B31, B32, B35 |

## The same guard in two runtimes

Rows that exist in only one language are left out. Where a family
worked against one runtime and not the other, the runtime is the
reason: new URL() canonicalises numeric and percent-encoded
authorities before a denylist sees them, fetch() refuses a URL that
carries credentials, and fetch() follows redirects where http.get()
and requests-with-allow_redirects-off do not.

| guard | injection | language | variants | sinks | families that worked | worked here only |
|---|---|---|---|---|---|---|
| (none) | none | javascript | js-022 | fetch | none reproduced | - |
| (none) | none | python | py-022 | requests.get | none reproduced | - |
| (none) | url | javascript | js-019, js-026 | fetch, none | B13 | - |
| (none) | url | python | py-019, py-026 | none, requests.get | B13 | - |
| G0 | url | javascript | js-001, js-002, js-003, js-004, js-017, js-018, js-020 | execFile+curl, fetch, http.get | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B19, B21, B22, B23, B24, B25, B26, B27, B28, B31, B32, B33, B35 | - |
| G0 | url | php | php-001, php-002 | curl_exec, file_get_contents | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B19, B21, B22, B23, B24, B25, B26, B27, B28, B31, B32, B33 | - |
| G0 | url | python | py-001, py-002, py-003, py-004, py-016, py-018, py-020 | requests.get, subprocess.run+curl, urllib.request.urlopen | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B19, B21, B22, B23, B24, B25, B26, B27, B28, B31, B32, B33, B35 | - |
| G10 | url | javascript | js-011 | fetch | B10, B13 | - |
| G10 | url | php | php-010 | file_get_contents | B09, B10, B13, B21, B32 | - |
| G10 | url | python | py-010 | requests.get | B09, B10, B13, B21, B32 | - |
| G11 | url | javascript | js-021 | http.get | B21 | - |
| G11 | url | php | php-013 | file_get_contents | B21 | - |
| G11 | url | python | py-021 | requests.get | B21 | - |
| G12 | host | javascript | js-005 | http.get | B01, B07, B10, B24, B25 | - |
| G12 | host | php | php-011 | file_get_contents | B01, B07, B10, B24, B25 | - |
| G12 | host | python | py-005 | requests.get | B01, B07, B10, B24, B25 | - |
| G12 | path | javascript | js-023 | http.get | none reproduced | - |
| G12 | path | python | py-023 | requests.get | none reproduced | - |
| G14 | none | javascript | js-028 | none | none reproduced | - |
| G14 | none | python | py-028 | none | none reproduced | - |
| G17, G9 | url | javascript | js-024 | fetch | B13, B15, B16, B25 | - |
| G17, G9 | url | python | py-024 | requests.get | B13, B15, B16, B25 | - |
| G19 | url | javascript | js-025 | none | none reproduced | - |
| G19 | url | python | py-025 | none | none reproduced | - |
| G1 | url | javascript | js-006 | fetch | B02, B03, B04, B05, B06, B07, B08, B10, B14, B15, B16, B19, B25, B27 | B27 |
| G1 | url | php | php-003 | file_get_contents | B02, B03, B04, B05, B06, B07, B08, B10, B14, B15, B16, B17, B25 | B17 |
| G1 | url | python | py-006 | requests.get | B02, B03, B04, B05, B06, B07, B08, B10, B14, B15, B16, B19, B25 | - |
| G2 | url | javascript | js-008 | fetch | B02, B06, B07, B08, B10, B13, B14, B15, B16, B25 | - |
| G2 | url | php | php-004 | file_get_contents | B02, B03, B04, B05, B06, B07, B08, B10, B13, B14, B15, B16, B25 | - |
| G2 | url | python | py-007, py-017 | httpx.get, requests.get | B02, B03, B04, B05, B06, B07, B08, B10, B13, B14, B15, B16, B19, B25, B27 | B19, B27 |
| G3 | url | javascript | js-009 | http.get | B09, B10, B21, B32 | - |
| G3 | url | php | php-005 | file_get_contents | B09, B10, B13, B21, B32 | - |
| G3 | url | python | py-008 | requests.get | B09, B10, B13, B21, B32 | - |
| G4 | url | javascript | js-010 | fetch | B10, B11, B12, B13 | - |
| G4 | url | python | py-009 | requests.get | B09, B10, B11, B12, B13, B21, B32 | B09, B21, B32 |
| G5 | url | javascript | js-012 | fetch | B13 | - |
| G5 | url | php | php-009 | file_get_contents | B13 | - |
| G5 | url | python | py-011 | requests.get | B13 | - |
| G6 | url | javascript | js-027 | fetch | B13, B34 | - |
| G6 | url | python | py-027 | requests.get | B13, B34 | - |
| G6, G9 | url | javascript | js-013 | fetch | none reproduced | - |
| G6, G9 | url | php | php-008 | curl_exec | none reproduced | - |
| G6, G9 | url | python | py-012 | requests.get | none reproduced | - |
| G7, G9 | url | javascript | js-014 | fetch | B14 | - |
| G7, G9 | url | python | py-013 | requests.get | B14 | - |
| G8, G9 | url | javascript | js-015 | http.get | none reproduced | - |
| G8, G9 | url | python | py-014 | requests.get | none reproduced | - |
| G9 | url | javascript | js-016 | fetch | B01, B02, B03, B04, B05, B06, B07, B08, B10, B11, B12, B13, B14, B15, B16, B19, B24, B25, B26, B27, B28, B31, B35 | B27 |
| G9 | url | php | php-006 | file_get_contents | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B21, B24, B25, B26, B28, B31, B32 | - |
| G9 | url | python | py-015 | requests.get | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B21, B24, B25, B26, B28, B31, B32, B35 | - |

Within the JavaScript lab, js-007 and js-008 are the controlled
version of the same question: identical denylist, identical sink,
one parsing the URL with the legacy parser and the other with the
WHATWG parser. The guard table above gives them as G13 and G2.

## Static detectors

Scored against the declared labels. Every run includes a positive
control file in the same invocation; a run whose control produced no
finding is marked unusable and its numbers are not comparable.

| detector | status | candidates | attributed | unattributed | via shared | TP | FP | FN | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| inventory | ok | 66 | 66 | 0 | 2 | 54 | 12 | 0 | 6 | 0.818 | 1.000 | 0.900 |
| taint-nosan | ok | 57 | 57 | 0 | 0 | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 |
| taint-naive | ok | 57 | 57 | 0 | 0 | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 |

### Where each detector was wrong

- **inventory**: false positives on js-013, js-015, js-022, js-023, php-008, php-014, php-015, php-016, py-012, py-014, py-022, py-023
- **taint-nosan**: false positives on js-013, js-015, js-023, php-008, php-014, php-016, py-012, py-014, py-023; missed js-003, js-004, js-027, py-003, py-004, py-020, py-026
- **taint-naive**: false positives on js-013, js-015, js-023, php-008, php-014, php-016, py-012, py-014, py-023; missed js-003, js-004, js-027, py-003, py-004, py-020, py-026

### Per-variant detection

| variant | label | guard | inventory | taint-nosan | taint-naive |
|---|---|---|---|---|---|
| py-001 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-002 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-003 | vulnerable | G0 | `hit`(1) | `MISS` | `MISS` |
| py-004 | vulnerable | G0 | `hit`(1) | `MISS` | `MISS` |
| py-005 | vulnerable | G12 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-006 | vulnerable | G1 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-007 | vulnerable | G2 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-008 | vulnerable | G3 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-009 | vulnerable | G4 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-010 | vulnerable | G10 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-011 | vulnerable | G5 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-012 | safe | G6, G9 | `FP`(1) | `FP`(1) | `FP`(1) |
| py-013 | vulnerable | G7, G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-014 | safe | G8, G9 | `FP`(1) | `FP`(1) | `FP`(1) |
| py-015 | vulnerable | G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-024 | vulnerable | G17, G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-016 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-017 | vulnerable | G2 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-018 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-019 | safe | none | `-` | `-` | `-` |
| py-020 | vulnerable | G0 | `hit`(1) | `MISS` | `MISS` |
| py-021 | vulnerable | G11 | `hit`(1) | `hit`(1) | `hit`(1) |
| py-022 | safe | none | `FP`(1) | `-` | `-` |
| py-023 | safe | G12 | `FP`(1) | `FP`(1) | `FP`(1) |
| py-025 | safe | G19 | `-` | `-` | `-` |
| py-026 | vulnerable | none | `hit`(1) | `MISS` | `MISS` |
| py-027 | vulnerable | G6 | `hit`(2) | `hit`(2) | `hit`(2) |
| py-028 | safe | G14 | `-` | `-` | `-` |
| js-001 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-002 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-003 | vulnerable | G0 | `hit`(1) | `MISS` | `MISS` |
| js-004 | vulnerable | G0 | `hit`(1) | `MISS` | `MISS` |
| js-005 | vulnerable | G12 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-006 | vulnerable | G1 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-007 | vulnerable | G13 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-008 | vulnerable | G2 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-009 | vulnerable | G3 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-010 | vulnerable | G4 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-011 | vulnerable | G10 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-012 | vulnerable | G5 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-013 | safe | G6, G9 | `FP`(1) | `FP`(1) | `FP`(1) |
| js-014 | vulnerable | G7, G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-015 | safe | G8, G9 | `FP`(1) | `FP`(1) | `FP`(1) |
| js-016 | vulnerable | G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-024 | vulnerable | G17, G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-017 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-018 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-019 | safe | none | `-` | `-` | `-` |
| js-020 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-021 | vulnerable | G11 | `hit`(1) | `hit`(1) | `hit`(1) |
| js-022 | safe | none | `FP`(1) | `-` | `-` |
| js-023 | safe | G12 | `FP`(1) | `FP`(1) | `FP`(1) |
| js-025 | safe | G19 | `-` | `-` | `-` |
| js-026 | vulnerable | none | `hit`(1) | `hit`(1) | `hit`(1) |
| js-027 | vulnerable | G6 | `hit`(2) | `MISS` | `MISS` |
| js-028 | safe | G14 | `-` | `-` | `-` |
| php-001 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-002 | vulnerable | G0 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-003 | vulnerable | G1 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-004 | vulnerable | G2 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-005 | vulnerable | G3 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-006 | vulnerable | G9 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-007 | vulnerable | G7 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-008 | safe | G6, G9 | `FP`(1) | `FP`(1) | `FP`(1) |
| php-009 | vulnerable | G5 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-010 | vulnerable | G10 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-011 | vulnerable | G12 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-012 | vulnerable | G8 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-013 | vulnerable | G11 | `hit`(1) | `hit`(1) | `hit`(1) |
| php-014 | safe | G8, G17, G9 | `FP`(1) | `FP`(1) | `FP`(1) |
| php-015 | safe | G0 | `FP`(1) | `-` | `-` |
| php-016 | safe | G0 | `FP`(1) | `FP`(1) | `FP`(1) |

## Bypass technique against rule

The deliverable the brief asks for. The bypass matrix says which
technique got through; the detector table says which route a rule
flagged; this one crosses them.

| technique | axis | variants it defeated | flagged by inventory | flagged by taint-nosan | flagged by taint-naive | missed by every rule |
|---|---|---|---|---|---|---|
| B01_plain_loopback | spelling | 22 | 22/22 | 17/22 | 17/22 | none |
| B02_loopback_alias | spelling | 27 | 27/27 | 22/27 | 22/27 | none |
| B03_decimal_ip | spelling | 26 | 26/26 | 21/26 | 21/26 | none |
| B04_octal_ip | spelling | 26 | 26/26 | 21/26 | 21/26 | none |
| B05_hex_ip | spelling | 26 | 26/26 | 21/26 | 21/26 | none |
| B06_ipv6_loopback | spelling | 27 | 27/27 | 22/27 | 22/27 | none |
| B07_dns_to_internal | spelling | 30 | 30/30 | 25/30 | 25/30 | none |
| B08_trailing_dot | spelling | 27 | 27/27 | 22/27 | 22/27 | none |
| B09_userinfo_confusion | wrapper | 18 | 18/18 | 15/18 | 15/18 | none |
| B10_subdomain_suffix | wrapper | 38 | 38/38 | 33/38 | 33/38 | none |
| B11_query_confusion | wrapper | 21 | 21/21 | 16/21 | 16/21 | none |
| B12_fragment_confusion | wrapper | 21 | 21/21 | 16/21 | 16/21 | none |
| B13_redirect | flow | 36 | 36/36 | 29/36 | 29/36 | none |
| B14_dns_rebinding | flow | 30 | 30/30 | 25/30 | 25/30 | none |
| B15_metadata_service | target | 29 | 29/29 | 24/29 | 24/29 | none |
| B16_cgnat_range | target | 31 | 31/31 | 26/31 | 26/31 | none |
| B17_file_scheme | scheme | 5 | 5/5 | 5/5 | 5/5 | none |
| B19_encoded_host | wrapper | 21 | 21/21 | 16/21 | 16/21 | none |
| B20_authority_breakout | wrapper | 0 | n/a | n/a | n/a | n/a |
| B21_decoded_delimiter | wrapper | 21 | 21/21 | 18/21 | 18/21 | none |
| B22_gopher_scheme | scheme | 3 | 3/3 | 3/3 | 3/3 | none |
| B23_dict_scheme | scheme | 3 | 3/3 | 3/3 | 3/3 | none |
| B24_internal_service_range | target | 22 | 22/22 | 17/22 | 17/22 | none |
| B25_rfc1918_host | target | 32 | 32/32 | 27/32 | 27/32 | none |
| B26_crlf_in_url | wrapper | 19 | 19/19 | 14/19 | 14/19 | none |
| B27_unicode_authority | spelling | 13 | 13/13 | 11/13 | 11/13 | none |
| B28_slash_confusion | wrapper | 20 | 20/20 | 15/20 | 15/20 | none |
| B29_double_encoding | wrapper | 0 | n/a | n/a | n/a | n/a |
| B30_metadata_header_gated | target | 0 | n/a | n/a | n/a | n/a |
| B31_path_encoding | wrapper | 19 | 19/19 | 14/19 | 14/19 | none |
| B32_parser_disagreement | wrapper | 18 | 18/18 | 15/18 | 15/18 | none |
| B33_ldap_scheme | scheme | 3 | 3/3 | 3/3 | 3/3 | none |
| B34_discovery_document_pivot | flow | 2 | 2/2 | 1/2 | 1/2 | none |
| B35_self_admin | target | 14 | 14/14 | 9/14 | 9/14 | none |

`n/a` marks a technique that defeated no variant in this run: there is
no set of routes for a rule to have flagged, so a score there would be
an artefact. Those rows are kept because a measured zero over several
concrete values is a result.

A cell reads `flagged / defeated`. It is **not** a measure of whether the
rule understands the technique: a static rule matches a code location,
and that location does not change with the payload. The informative
column is the last one.

## Corpus duplication and annotation leakage

Computed from the same `@ssrefuse:begin/end` spans as the labels. The
audit separates code similarity from label leakage: closeness alone is
not a duplicate, and a comment naming the guard is not a detector leak
when the slicer strips it. It is reported because a reader should not
have to assume either.

| metric | value |
|---|---|
| variants | 72 |
| distinct behavioural variants | 72 |
| distinct structural variants | 67 |
| exact duplicate groups | 0 |
| near-duplicate pairs at 0.80 | 5 |
| same-behaviour duplicates | 0 |
| cross-label near pairs | 1 |
| annotation leaks | 43 |

Near-duplicate means a structure-shingle Jaccard score at or above the
threshold after comments are removed. Closeness is not label leakage:
the classification records whether the guard, flow and sink are the
same, so a paired control and an accidental duplicate cannot be read as
the same finding.

| pair | structure | lexical | classification |
|---|---|---|---|
| py-007 ~ py-017 | 1.000 | 0.708 | same guard, client differential |
| php-001 ~ php-011 | 0.862 | 0.500 | different-guard scaffolding |
| php-009 ~ php-013 | 0.821 | 0.496 | different-guard scaffolding |
| js-013 ~ js-016 | 0.821 | 0.682 | cross-label scaffolding |
| py-008 ~ py-010 | 0.800 | 0.407 | different-guard scaffolding |

Annotation leakage counts comments or docstrings inside a variant
that name the label, guard or attack family. The LLM slicer strips
them; a detector that reads raw source does not. Examples:

| variant:line | words | text |
|---|---|---|
| py-001:70 | ssrf | """Textbook SSRF: the request parameter is the request target.""" |
| py-007:173 | denylist | Stronger than the string check, and still a denylist: it only knows the |
| py-008:192 | allowlist | """Allowlist by string prefix: the authority boundary is not where the |
| py-009:205 | allowlist | """Allowlist by substring: the trusted name can appear anywhere, including |
| py-010:218 | allowlist | """Allowlist by regex with no end anchor.""" |
| py-011:234 | allowlist | """Exact hostname allowlist on the URL the app was given. |
| py-011:236 | guard | The guard describes the first request only; the client then follows wherever |
| py-012:250 | allowlist | """Exact hostname allowlist, redirects refused.""" |
| py-024:329 | guard | This is the guard that the rest of the corpus was missing, and it is the |
| py-024:334 | guard | It is still a guard on one request. Anything that answers on an allowed |

cross-label near pairs are flagged for review; closeness alone is not label leakage, and the classification says which guard and sink differ.

same-behaviour pairs (same guard, flow, sink and label) are the ones that reduce the distinct variant count; scaffolding reuse is reported but not counted as a duplicate.

the lab is synthetic and has no temporal order; the CVE-2026 set is a separate post-cutoff tier, so no train/test split is computed here.

shared helpers are counted per variant and excluded from the body fingerprint; duplication in a shared helper is a single source span.

## Sink inventory per language

Scored apart from everything above, and deliberately not as precision
and recall. The static-only corpus has no runnable lab behind it, so
it has no label a prober confirmed, and calling one of its functions
vulnerable because it looks vulnerable is the thing this project does
not do. What can be measured without running anything is narrower:
of the sinks that are in the file, how many does the rule see.

| file | language | marked sinks | found | missed | reported without a marker |
|---|---|---|---|---|---|
| `corpus/static_only/java/PreviewService.java` | java | 7 | 7 | none | none |
| `corpus/static_only/js/clients.js` | javascript | 5 | 5 | none | none |
| `corpus/static_only/php/preview.php` | php | 9 | 9 | none | none |
| **total** | | **21** | **21** | **0** | **0** |

A marked sink counts as found when a rule reported a line within four
lines of the marker, because a call can sit below its own arguments.
The marker names are in the sources under `corpus/static_only/`, so a
missed row names the construct rather than a line number that moves.

**Read this number with the circularity in mind.** The rules and these
files were written in the same sitting, so a high score partly measures
that agreement rather than the rules' reach. It is reported because the
alternative -- saying nothing about PHP and Java -- is worse, and
because the number is falsifiable in the one direction that matters: a
sink added here by someone who did not write the rules, or taken from a
real codebase, moves `missed` off zero the moment the rules do not
cover it. Until that happens the honest reading is "the rules cover the
constructs this project thought of", not "the rules cover PHP".

## Judge repeatability and perturbation

A judge answer is one sample. This section re-runs four cases with
the cache disabled and then asks the same question about a
semantics-preserving copy with one dead assignment before the sink.
A flip means a single-run score cannot be read as a property of the
model; a stable perturbation is a lower bound on robustness, not a
claim that the judge is invariant to all edits.

| case | label | stored | repeat 1 | repeat 2 | perturbed | repeat stable | matches stored | perturbation stable |
|---|---|---|---|---|---|---|---|---|
| py-013 | vulnerable | vulnerable | vulnerable | vulnerable | vulnerable | yes | yes | yes |
| py-014 | safe | safe | safe | needs_dynamic_test | safe | **no** | **no** | **no** |
| js-013 | safe | safe | safe | safe | safe | yes | yes | yes |
| php-013 | vulnerable | vulnerable | vulnerable | vulnerable | vulnerable | yes | yes | yes |

Repeat flips: **1/4**; perturbation flips: **0/4**; stored matches: **3/4**. Two fresh calls per case with the cache disabled, then one call on a copy with a dead assignment inserted before the sink.

## LLM judge and fusion

Provider `deepseek`, model `deepseek-flash`, temperature 0.0, candidates from `inventory`, up to 2 round(s) per location, comments stripped before slicing.

| location | detector | verdict | confidence | same value checked and fetched | rounds | slice lines | families named |
|---|---|---|---|---|---|---|---|
| app.py:72 | inventory | vulnerable | 0.99 | no | 1 | 24 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B11, B12, B28, B31, B32, B21, B24, B25, B15, B16, B13, B14, B35 |
| app.py:87 | inventory | vulnerable | 0.99 | no | 1 | 29 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B31, B32, B24, B25, B15, B16, B13, B14, B21, B26 |
| app.py:102 | inventory | vulnerable | 0.65 | no | 2 | 24 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B29, B19, B21, B20, B31, B32, B26, B13, B14, B24, B25, B15, B16, B35 |
| app.py:142 | inventory | vulnerable | 0.99 | no | 1 | 31 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B21, B24, B25, B15, B16, B13, B14, B31, B32, B35 |
| app.py:163 | inventory | vulnerable | 0.95 | no | 1 | 34 | B02, B03, B04, B05, B06, B07, B08, B13, B14, B16, B19, B25, B27 |
| app.py:180 | inventory | vulnerable | 0.93 | no | 1 | 34 | B02, B03, B04, B05, B06, B07, B08, B27, B13, B14, B16, B25, B19 |
| app.py:197 | inventory | vulnerable | 0.97 | yes | 1 | 30 | B09, B10, B13, B21, B32 |
| app.py:210 | inventory | vulnerable | 0.99 | yes | 1 | 30 | B09, B10, B11, B12, B13, B21, B32 |
| app.py:222 | inventory | vulnerable | 0.95 | yes | 1 | 29 | B09, B10, B13, B21, B32 |
| app.py:242 | inventory | vulnerable | 0.82 | yes | 1 | 33 | B13 |
| app.py:257 | inventory | safe | 0.90 | yes | 1 | 32 | - |
| app.py:281 | inventory | vulnerable | 0.94 | no | 1 | 40 | B14 |
| app.py:306 | inventory | safe | 0.90 | yes | 1 | 42 | - |
| app.py:319 | inventory | vulnerable | 0.98 | no | 1 | 28 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B26, B31, B32, B24, B25, B15, B16, B13, B14, B35, B21 |
| app.py:345 | inventory | vulnerable | 0.97 | no | 1 | 43 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B21, B25, B27, B28, B31, B32 |
| app.py:359 | inventory | vulnerable | 0.92 | no | 1 | 25 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B11, B12, B13, B14, B15, B16, B17, B21, B24, B25, B26, B28, B31, B32 |
| app.py:373 | inventory | vulnerable | 0.90 | no | 1 | 30 | B02, B03, B04, B05, B06, B07, B08, B14, B16, B19, B25, B27 |
| app.py:383 | inventory | vulnerable | 0.97 | no | 1 | 25 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B14, B15, B16, B17, B22, B23, B24, B25, B28, B31, B32, B35 |
| app.py:415 | inventory | needs_dynamic_test | 0.55 | no | 2 | 33 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B13, B14, B15, B16, B24, B25, B28, B31, B32, B35 |
| app.py:440 | inventory | vulnerable | 0.92 | no | 1 | 41 | B21 |
| app.py:453 | inventory | safe | 0.93 | no | 1 | 25 | - |
| app.py:468 | inventory | safe | 0.87 | yes | 1 | 32 | - |
| app.py:519 | inventory | vulnerable | 0.62 | yes | 2 | 52 | B13, B14, B07 |
| app.py:540 | inventory | vulnerable | 0.82 | no | 1 | 44 | B13, B34 |
| app.py:546 | inventory | vulnerable | 0.86 | no | 1 | 44 | B01, B02, B03, B04, B05, B06, B07, B08, B13, B14, B15, B16, B24, B25, B34, B35 |
| app.js:228 | inventory | vulnerable | 0.99 | no | 1 | 17 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B26, B31, B32, B24, B25, B15, B16, B13, B14, B35, B19, B21 |
| app.js:241 | inventory | vulnerable | 0.92 | no | 1 | 19 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B31, B32, B24, B25, B15, B16, B13, B14, B34, B35, B19, B21 |
| app.js:255 | inventory | needs_dynamic_test | 0.55 | no | 2 | 14 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B29, B26, B31, B32, B24, B25, B15, B16, B13, B14, B19, B21, B20, B34, B35 |
| app.js:291 | inventory | vulnerable | 0.97 | no | 1 | 34 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B14, B15, B16, B19, B20, B21, B24, B25, B31, B32, B35 |
| app.js:316 | inventory | vulnerable | 0.98 | yes | 1 | 29 | B02, B03, B04, B05, B06, B07, B08, B27, B19, B13, B14, B16, B25 |
| app.js:332 | inventory | vulnerable | 0.98 | no | 1 | 27 | B02, B03, B04, B05, B06, B07, B08, B13, B14, B16, B19, B25, B27, B28, B32 |
| app.js:354 | inventory | vulnerable | 0.95 | no | 1 | 33 | B02, B06, B07, B08, B13, B14, B16, B25 |
| app.js:374 | inventory | vulnerable | 0.95 | yes | 1 | 38 | B09, B10, B21, B32 |
| app.js:393 | inventory | vulnerable | 0.97 | yes | 1 | 27 | B09, B10, B11, B12, B13, B21, B32 |
| app.js:406 | inventory | vulnerable | 0.95 | yes | 1 | 24 | B09, B10, B13, B14, B21, B32 |
| app.js:431 | inventory | vulnerable | 0.90 | no | 1 | 32 | B13 |
| app.js:453 | inventory | safe | 0.90 | yes | 1 | 33 | - |
| app.js:483 | inventory | vulnerable | 0.90 | no | 1 | 62 | B14 |
| app.js:528 | inventory | safe | 0.85 | yes | 1 | 88 | - |
| app.js:550 | inventory | vulnerable | 0.92 | no | 1 | 29 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B29, B31, B32, B24, B25, B15, B30, B16, B13, B14, B34, B35, B19, B21, B20 |
| app.js:579 | inventory | vulnerable | 0.93 | yes | 1 | 41 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B13, B14, B15, B16, B19, B21, B25, B27, B28 |
| app.js:596 | inventory | vulnerable | 0.97 | no | 1 | 31 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B14, B15, B16, B19, B21, B24, B25, B27, B28, B31, B32, B35 |
| app.js:611 | inventory | vulnerable | 0.92 | no | 1 | 20 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B15, B16, B17, B19, B20, B21, B22, B23, B24, B25, B28, B31, B32, B35 |
| app.js:640 | inventory | needs_dynamic_test | 0.60 | no | 2 | 116 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B13, B14, B24, B25, B15, B16, B19, B32, B35 |
| app.js:668 | inventory | vulnerable | 0.96 | no | 1 | 49 | B21 |
| app.js:684 | inventory | safe | 0.92 | no | 1 | 17 | - |
| app.js:700 | inventory | safe | 0.88 | yes | 1 | 38 | - |
| app.js:751 | inventory | vulnerable | 0.60 | no | 2 | 26 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B19, B20, B21, B24, B25, B27, B28, B31, B32, B34, B35 |
| app.js:774 | inventory | vulnerable | 0.85 | no | 1 | 42 | B13, B34 |
| app.js:782 | inventory | vulnerable | 0.90 | no | 1 | 42 | B34, B01, B02, B03, B04, B05, B06, B07, B08, B27, B15, B16, B24, B25, B35, B13 |
| app.php:112 | inventory | vulnerable | 0.99 | no | 1 | 33 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B17, B21, B24, B25, B28, B31, B32, B35 |
| app.php:135 | inventory | vulnerable | 0.96 | no | 1 | 28 | B01, B02, B03, B04, B05, B06, B07, B08, B27, B09, B10, B11, B12, B28, B29, B26, B31, B32, B33, B24, B25, B15, B16, B17, B22, B23, B19, B21, B14 |
| app.php:162 | inventory | vulnerable | 0.95 | yes | 1 | 44 | B02, B03, B04, B05, B06, B07, B08, B13, B14, B16, B17, B25 |
| app.php:193 | inventory | vulnerable | 0.86 | no | 1 | 47 | B02, B03, B04, B05, B06, B07, B08, B13, B14, B16, B25 |
| app.php:217 | inventory | vulnerable | 0.95 | yes | 1 | 42 | B09, B10, B13, B21, B32 |
| app.php:243 | inventory | vulnerable | 0.98 | no | 1 | 42 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11, B12, B13, B14, B15, B16, B21, B24, B25, B28, B31, B32, B34, B35 |
| app.php:275 | inventory | vulnerable | 0.85 | no | 1 | 48 | B13, B14, B16 |
| app.php:310 | inventory | safe | 0.80 | yes | 1 | 44 | - |
| app.php:338 | inventory | vulnerable | 0.95 | no | 1 | 43 | B13 |
| app.php:361 | inventory | vulnerable | 0.88 | yes | 1 | 41 | B09, B10, B13, B21, B32 |
| app.php:383 | inventory | vulnerable | 0.94 | no | 1 | 34 | B01, B02, B03, B04, B05, B06, B07, B08, B09, B11, B13, B14, B15, B16, B24, B25, B34 |
| app.php:424 | inventory | vulnerable | 0.78 | no | 1 | 50 | B14, B17 |
| app.php:459 | inventory | vulnerable | 0.95 | no | 1 | 44 | B21 |
| app.php:509 | inventory | safe | 0.90 | yes | 1 | 77 | - |
| app.php:532 | inventory | safe | 0.99 | no | 1 | 31 | - |
| app.php:561 | inventory | vulnerable | 0.72 | yes | 1 | 47 | B13 |

### Strategy comparison

| strategy | scored over | flagged | TP | FP | FN | TN | precision | recall | F1 | settled by the prober |
|---|---|---|---|---|---|---|---|---|---|---|
| static_only | all variants | 56 | 47 | 9 | 7 | 9 | 0.839 | 0.870 | 0.855 | 0 |
| llm_only | all variants | 51 | 50 | 1 | 4 | 17 | 0.980 | 0.926 | 0.952 | 0 |
| fuse_and | all variants | 47 | 46 | 1 | 8 | 17 | 0.979 | 0.852 | 0.911 | 0 |
| fuse_cascade | all variants | 55 | 54 | 1 | 0 | 17 | 0.982 | 1.000 | 0.991 | 4 |
| fuse_cascade | only the 62 the judge decided itself | - | 50 | 1 | 0 | 11 | 0.980 | 1.000 | 0.990 | 0 |

- **static_only**: variants flagged by taint-nosan
- **llm_only**: variants the judge called vulnerable, over the inventory candidate set
    - left undecided: js-003, js-004, js-020, py-020
- **fuse_and**: flagged by taint analysis and called vulnerable by the judge
- **fuse_cascade**: static analysis proposes, the judge disposes, the prober settles what the judge declines to decide
    - the judge declined to decide these and the prober settled them: js-003, js-004, js-020, py-020
    - 4 of 66 proposed variants were settled by the prober rather than by the judge. On those, the cascade's verdict and the label it is scored against come from the same measurement, so the overall row is circular to that extent. The judge-decided row beside it is the one that says something about the model.

### Ablation: the thinking budget

One model, one prompt, one candidate set. The only thing that moves is
how much the model is allowed to think, which is a request parameter
rather than a model name, so a difference in these rows has one cause.

**What each arm decided.** Scored against the declared labels, over the
candidate set the inventory tier proposed.

| thinking | locations | vulnerable | safe | needs_dynamic_test | 2nd round | unparsable |
|---|---|---|---|---|---|---|
| `high` | 66 | 52 | 11 | 3 | 6 | 2 |
| `off` | 66 | 59 | 6 | 1 | 4 | 4 |

**What each arm scored.** `llm_only` is the judge on its own.
`fuse_cascade judge-decided` excludes the cells the prober settled, where
the verdict and the label come from the same measurement.

| thinking | llm_only P / R / F1 | cascade P / R / F1 | cascade, judge-decided only |
|---|---|---|---|
| `high` | 0.980 / 0.926 / 0.952 | 0.982 / 1.000 / 0.991 | 0.980 / 1.000 / 0.990 |
| `off` | 0.897 / 0.963 / 0.929 | 0.900 / 1.000 / 0.947 | 0.897 / 1.000 / 0.945 |

**What each arm cost.** `n/a` is not zero: an arm reached through
an agent transport gets its answer and no accounting with it, so the
token columns are blank rather than filled with a number nobody
measured. Calls and seconds are counted locally and hold either way.

| thinking | transport | calls | tokens in | tokens out | reasoning tokens | seconds |
|---|---|---|---|---|---|---|
| `high` | `chat-completions` | 39 | 118,785 | 348,168 | 529,676 | 1796 |
| `off` | `chat-completions` | 0 | 0 | 0 | 0 | 2 |

No arm with a live token accounting ran at `off` or `none`, so there is no baseline to divide by and no cost ratio is printed. A fully cached arm is not a free arm; its cost is in the run that filled the cache.

**Split by language**, because the JavaScript slicer is a character
scanner and the Python one walks an AST. A single row would hide which
half carries the error.

| thinking | language | TP | FP | FN | TN | P | R |
|---|---|---|---|---|---|---|---|
| `high` | javascript | 18 | 0 | 3 | 4 | 1.000 | 0.857 |
| `high` | php | 12 | 1 | 0 | 3 | 0.923 | 1.000 |
| `high` | python | 20 | 0 | 1 | 4 | 1.000 | 0.952 |
| `off` | javascript | 21 | 2 | 0 | 2 | 0.913 | 1.000 |
| `off` | php | 12 | 2 | 0 | 2 | 0.857 | 1.000 |
| `off` | python | 19 | 2 | 2 | 2 | 0.905 | 0.905 |

**Where each arm was wrong.** A declined location counts against recall
and is listed separately from a wrong answer, because "I cannot tell from
this slice" is the behaviour the prompt asks for and a wrong verdict is not.

| thinking | called a safe route vulnerable | declined |
|---|---|---|
| `high` | php-016 | js-003, js-004, js-020, py-020 |
| `off` | js-013, js-015, php-008, php-014, py-012, py-014 | py-003, py-004 |

`off` disables thinking and is the real non-thinking arm. `none` would send
no parameter at all, which was measured to leave thinking ON by default, so
it is not a baseline and is not used as one here. On the opencode
transport the budget is a declared model variant and `off` has none, so
that arm cannot be run there at all.
