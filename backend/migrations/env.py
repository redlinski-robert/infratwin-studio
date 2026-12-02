from alembic import context
from sqlalchemy import create_engine, pool
from app.db import Base, DATABASE_URL
from app import models

def offline():
    context.configure(url=DATABASE_URL,target_metadata=Base.metadata,literal_binds=True,dialect_opts={'paramstyle':'named'})
    with context.begin_transaction(): context.run_migrations()
def online():
    engine=create_engine(DATABASE_URL,poolclass=pool.NullPool)
    with engine.connect() as conn:
        context.configure(connection=conn,target_metadata=Base.metadata)
        with context.begin_transaction(): context.run_migrations()
if context.is_offline_mode(): offline()
else: online()
