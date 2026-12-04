"""Read-only repository layer over the imported SQLite read model.

Functions take an explicit ``sqlite3.Connection`` so the Flask request layer can
own connection lifetime and tests can use an in-memory database. Connections
must use ``sqlite3.Row`` as their row factory.
"""
