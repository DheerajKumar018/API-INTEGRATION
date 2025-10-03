import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# Default to a local rag.db inside the current project directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
default_sqlite_url = f"sqlite:///{os.path.join(BASE_DIR, 'rag.db')}"

DATABASE_URL = os.getenv("DATABASE_URL", default_sqlite_url)

# For SQLite, need special args; for Postgres/MySQL these are ignored
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
