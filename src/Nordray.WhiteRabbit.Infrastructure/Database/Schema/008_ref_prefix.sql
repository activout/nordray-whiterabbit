-- A binding without an exact ref may be limited to refs that start with a prefix, e.g. refs/tags/v for release tags.
ALTER TABLE WorkloadBindings ADD COLUMN RefPrefix TEXT;  -- e.g. "refs/tags/v", or NULL for any ref
