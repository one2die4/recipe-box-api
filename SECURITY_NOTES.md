# Security baseline

2026-11-14

- Anonymous `GET /recipes` → 200 OK → Returns all recipes, including non-public ones (e.g., "Secret family hot sauce", `is_public: false`).
- Anonymous `PATCH /recipes/3` → 200 OK → Updates the title of the non-public recipe (no authentication or identity check).
- Anonymous `DELETE /recipes/3` → 204 No Content → Deletes the non-public recipe; it no longer appears in `GET /recipes`.