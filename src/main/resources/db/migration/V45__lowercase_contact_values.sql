-- Points of contact are compared as stored, lowercased (DB-6): lower() on the column kept
-- idx_server_poc_value and idx_server_contact_email from answering "servers this person is a
-- contact for". The application has always written them lowercased; this makes sure of rows
-- written some other way, without touching any that would collide with a row already
-- holding the lowercased value (the scraped list is replaced at the next sweep anyway, and a
-- managed address that collided is already there in lowercase).

UPDATE directory_server_poc
   SET poc_value = LOWER(poc_value)
 WHERE poc_value <> LOWER(poc_value);

UPDATE server_contact
   SET email = LOWER(email)
 WHERE email IS NOT NULL
   AND email <> LOWER(email)
   AND NOT EXISTS (
       SELECT 1 FROM server_contact other
        WHERE other.server_id = server_contact.server_id
          AND other.email = LOWER(server_contact.email));
