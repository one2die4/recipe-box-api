# Recipe API Security Audit

Date: 2026-11-27  
Auditor: Sean Anderson  

## 1. Safe Password Storage

**Check**  
Inspect `users` table in SQLite.

- Command: `SELECT id, username, email, password_hash, role FROM users;`

**Expected**  
Passwords are stored as secure hashes (not plaintext).

**Observed**  
`password_hash` column contains long `scrypt:...` strings, not readable passwords.

**Conclusion**  
✅ Passwords are safely stored as hashes.


## 2. Authentication on Recipe Creation (POST /recipes)

**Checks**

1. Anonymous create:
   - `curl -i -X POST /recipes` (no `Authorization` header)

2. Authenticated create:
   - `curl -i -X POST /recipes` with `Authorization: Bearer <valid_token>`

**Expected**

- Anonymous: `401 UNAUTHORIZED`
- Authenticated owner: `201 CREATED` with recipe JSON

**Observed**

- Anonymous:
  - `401 UNAUTHORIZED`
  - Body: `{"error": "missing or invalid authorization header"}`

- Authenticated:
  - `201 CREATED`
  - Body: recipe JSON (e.g. `"Authorized Test Recipe"`)

**Conclusion**  
✅ Recipe creation requires valid authentication; anonymous users cannot create recipes.


## 3. Recipe Read Access (GET /recipes/<id>)

**Check**

- Anonymous `GET /recipes/<id>` for existing recipe.

**Expected**  
If recipes are public: `200 OK` with recipe JSON.

**Observed**

- `200 OK`
- Body: full recipe JSON (e.g. `"Authorized Test Recipe"`)

**Conclusion**  
✅ Recipes are readable without authentication (public‑read behavior).  
(If private recipes are desired in the future, this will need tightening.)


## 4. Recipe Update Authorization (PATCH /recipes/<id>)

**Check**

- Authenticated `PATCH /recipes/<id>` as user `testowner`:
  - Changes `title` and `ingredients`.

**Expected**

- Only the recipe owner (or admin) should be allowed.
- Non‑owners should receive `403 FORBIDDEN`.

**Observed**

- `200 OK`
- Body: recipe updated (e.g. title changed to `"Modified By Testowner"`).
- Route uses `@require_auth` but **does not check `owner_id` or role`.  
  SQL: `UPDATE recipes SET ... WHERE id = ?`

**Conclusion**  
❌ Any authenticated user can update any recipe; ownership is not enforced on updates.


## 5. Recipe Delete Authorization (DELETE /recipes/<id>)

**Check**

- Authenticated `DELETE /recipes/1` as user `testowner` (not necessarily the owner).

**Expected**

- Only the recipe owner (or admin) should be allowed.
- Non‑owners should receive `403 FORBIDDEN`.

**Observed**

- `204 NO CONTENT`
- Recipe deleted if it exists.
- Route uses `@require_auth` but **does not check `owner_id` or role`.  
  SQL: `DELETE FROM recipes WHERE id = ?`

**Conclusion**  
❌ Any authenticated user can delete any recipe; ownership is not enforced on deletes.


## 6. Middleware / Centralized Auth

**Observed**

- `@require_auth` is used on:
  - `PATCH /recipes/<id>`
  - `DELETE /recipes/<id>`
- `POST /recipes` has inline JWT checks (not via `@require_auth`).
- `GET /recipes/<id>` does not require auth.

**Conclusion**

- ✅ Writes (PATCH/DELETE) are behind central auth middleware.
- ✅ POST /recipes is protected by explicit JWT checks.
- ℹ️ Ownership and role checks are not yet implemented on writes; any authenticated user can modify/delete any recipe.
