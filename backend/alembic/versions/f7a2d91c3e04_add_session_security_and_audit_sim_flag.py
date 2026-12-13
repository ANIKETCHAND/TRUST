"""add session security states and audit simulation flag

Revision ID: f7a2d91c3e04
Revises: e3c1b92a4f10
Create Date: 2026-12-13 13:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f7a2d91c3e04'
down_revision: Union[str, None] = 'e3c1b92a4f10'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'session_security_states',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('agent_id', sa.String(length=36), nullable=False),
        sa.Column('session_id', sa.String(length=128), nullable=False),
        sa.Column('tainted', sa.Boolean(), nullable=False, server_default=sa.text('0')),
        sa.Column('taint_level', sa.String(length=32), nullable=False, server_default='CLEAN'),
        sa.Column('taint_sources', sa.JSON(), nullable=False),
        sa.Column('tool_history', sa.JSON(), nullable=False),
        sa.Column('turn_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('last_provenance_id', sa.String(length=36), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'agent_id', 'session_id', name='uq_session_security_tenant_agent_session'),
    )
    op.create_index(op.f('ix_session_security_states_tenant_id'), 'session_security_states', ['tenant_id'], unique=False)
    op.create_index(op.f('ix_session_security_states_agent_id'), 'session_security_states', ['agent_id'], unique=False)
    op.create_index(op.f('ix_session_security_states_session_id'), 'session_security_states', ['session_id'], unique=False)
    op.create_index(op.f('ix_session_security_states_tainted'), 'session_security_states', ['tainted'], unique=False)

    with op.batch_alter_table('audit_events', schema=None) as batch_op:
        batch_op.add_column(sa.Column('is_simulated', sa.Boolean(), nullable=False, server_default=sa.text('0')))
        batch_op.create_index(batch_op.f('ix_audit_events_is_simulated'), ['is_simulated'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('audit_events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_audit_events_is_simulated'))
        batch_op.drop_column('is_simulated')

    op.drop_index(op.f('ix_session_security_states_tainted'), table_name='session_security_states')
    op.drop_index(op.f('ix_session_security_states_session_id'), table_name='session_security_states')
    op.drop_index(op.f('ix_session_security_states_agent_id'), table_name='session_security_states')
    op.drop_index(op.f('ix_session_security_states_tenant_id'), table_name='session_security_states')
    op.drop_table('session_security_states')
