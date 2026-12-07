# PostgreSQL migrations

`0001_initial.sql` is the clean OwlAuth v1 baseline. Apply it to an empty PostgreSQL database. v0 migration histories are rejected; they are not upgraded in place. After v1 is deployed, add ordered migrations and keep the applied migration bytes unchanged.

`0002_oidc_provider_options.sql` adds revision-fenced provider options. Existing registrations retain the default requirements: advertised S256 and automatic client authentication selection.

`0003_hosted_presentation_and_locale.sql` adds Project presentation with an independent revision and stores optional locale hints for browser logout and email challenges. Applying it preserves the existing security revisions and OIDC options.
