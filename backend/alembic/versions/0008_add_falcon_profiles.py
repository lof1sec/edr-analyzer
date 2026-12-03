"""Add falcon_profiles table for reusable CrowdStrike Falcon API client IDs.

Revision ID: 0008_add_falcon_profiles
Revises: 0007_graph_view_states
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "0008_add_falcon_profiles"
down_revision = "0007_graph_view_states"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "falcon_profiles" in set(inspect(op.get_bind()).get_table_names()):
        return

    op.create_table(
        "falcon_profiles",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("client_id", sa.String(length=128), nullable=False),
        sa.Column("cloud_region", sa.String(length=32), nullable=False, server_default="us2"),
        sa.Column(
            "repository",
            sa.String(length=128),
            nullable=False,
            server_default="search-all",
        ),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_falcon_profiles_id"), "falcon_profiles", ["id"], unique=False)
    op.create_index(op.f("ix_falcon_profiles_name"), "falcon_profiles", ["name"], unique=True)


def downgrade() -> None:
    op.drop_index(op.f("ix_falcon_profiles_name"), table_name="falcon_profiles")
    op.drop_index(op.f("ix_falcon_profiles_id"), table_name="falcon_profiles")
    op.drop_table("falcon_profiles")
