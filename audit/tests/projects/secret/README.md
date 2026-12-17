# secret fixture
config.txt contains a FAKE api_key value (invented for tests, not a real
credential). Expected: GV-SECRET-004 finding, and the fake value must
never appear in findings/reports.
