-- Project names, attribute labels and managed LDAP attributes are unique whatever their case
-- (WEB-7, DB-9). The application checked that case-insensitively, but the constraints were
-- case sensitive, so two requests at once could make "Ops" and "OPS" - after which looking
-- either up by name matched two rows and failed. Each now has a lowercased key under a unique
-- constraint, written by the application alongside the value.
--
-- Rows that already differ only in case keep their names: the first of them (lowest id)
-- keeps the plain key and the others get it with their id after it, so the constraint can be
-- added without renaming anything somebody chose. Lookups by name find the first. (A row
-- whose own name is already exactly "<name> #<id>" of a later duplicate would collide; there
-- is no such row unless somebody made one on purpose.)

ALTER TABLE project ADD COLUMN name_key VARCHAR(280);

UPDATE project SET name_key = LOWER(name);

UPDATE project
   SET name_key = LOWER(name) || ' #' || CAST(id AS VARCHAR(20))
 WHERE EXISTS (
       SELECT 1 FROM project earlier
        WHERE LOWER(earlier.name) = LOWER(project.name)
          AND earlier.id < project.id);

ALTER TABLE project ALTER COLUMN name_key SET NOT NULL;

ALTER TABLE project ADD CONSTRAINT uk_project_name_key UNIQUE (name_key);

-- uk_project_name's own index already answers lookups by name.
DROP INDEX IF EXISTS idx_project_name;

ALTER TABLE server_attribute_definition ADD COLUMN name_key VARCHAR(160);
ALTER TABLE server_attribute_definition ADD COLUMN ldap_attribute_key VARCHAR(160);

UPDATE server_attribute_definition
   SET name_key = LOWER(name),
       ldap_attribute_key = LOWER(ldap_attribute);

UPDATE server_attribute_definition
   SET name_key = LOWER(name) || ' #' || CAST(id AS VARCHAR(20))
 WHERE EXISTS (
       SELECT 1 FROM server_attribute_definition earlier
        WHERE LOWER(earlier.name) = LOWER(server_attribute_definition.name)
          AND earlier.id < server_attribute_definition.id);

UPDATE server_attribute_definition
   SET ldap_attribute_key = LOWER(ldap_attribute) || ' #' || CAST(id AS VARCHAR(20))
 WHERE EXISTS (
       SELECT 1 FROM server_attribute_definition earlier
        WHERE LOWER(earlier.ldap_attribute) = LOWER(server_attribute_definition.ldap_attribute)
          AND earlier.id < server_attribute_definition.id);

ALTER TABLE server_attribute_definition ALTER COLUMN name_key SET NOT NULL;
ALTER TABLE server_attribute_definition ALTER COLUMN ldap_attribute_key SET NOT NULL;

ALTER TABLE server_attribute_definition
    ADD CONSTRAINT uk_server_attribute_definition_name_key UNIQUE (name_key);
ALTER TABLE server_attribute_definition
    ADD CONSTRAINT uk_server_attribute_definition_ldap_key UNIQUE (ldap_attribute_key);
