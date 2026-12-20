# The charts of 2027.1.0-alpha.12

The charts that the suite release `2027.1.0-alpha.12` pins, as they were in `internal/apps/*/testdata` before the charts of
`alpha.13` replaced them (commit `210c1ca`). The operator applies the lists of allowed values of `alpha.13` to the apps of a
`Suite` whose release has none (`release.BuiltinAllowedValues`): the tests check those lists against the charts that such a
release really runs. Test input only: nothing in testdata is published.
