# PostgreSQL migrations

`0001_initial.sql` is the clean OwlAuth v1 baseline. Apply it to an empty PostgreSQL database. v0 migration histories are rejected; they are not upgraded in place. After v1 is deployed, add ordered migrations and keep the applied migration bytes unchanged.
