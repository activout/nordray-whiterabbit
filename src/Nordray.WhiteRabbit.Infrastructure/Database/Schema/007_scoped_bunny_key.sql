-- The owner's bunny.net key is a scoped API key (bnyscpd_…) that rabbit creates from the account key. Its id lets
-- rabbit delete it when it is replaced; its expiry is shown by whoami. Bunny's /user does not accept scoped keys, so
-- the account's ids, read with the account key when the scoped key was created, are kept to answer it.
ALTER TABLE Users ADD COLUMN BunnyKeyId TEXT;
ALTER TABLE Users ADD COLUMN BunnyKeyExpiresUtc TEXT;   -- NULL: never expires (or an account key)
ALTER TABLE Users ADD COLUMN BunnyUserId TEXT;
ALTER TABLE Users ADD COLUMN BunnyAccountId TEXT;
