"""create result configuration and grading bands

Revision ID: 6cb83c427f97
Revises: ec9ad8ebb28f
Create Date: 2026-09-14 14:27:51.366434

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '6cb83c427f97'
down_revision = 'ec9ad8ebb28f'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Create result_grading_bands table
    op.create_table(
        'result_grading_bands',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('grade', sa.String(length=50), nullable=False),
        sa.Column('min_score', sa.Integer(), nullable=False),
        sa.Column('max_score', sa.Integer(), nullable=False),
        sa.Column('remark', sa.String(length=100), nullable=False),
        sa.Column('display_order', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint('display_order > 0', name='ck_result_grading_band_display_order_positive'),
        sa.CheckConstraint('max_score >= 0 AND max_score <= 100', name='ck_result_grading_band_max_score_range'),
        sa.CheckConstraint('min_score <= max_score', name='ck_result_grading_band_min_le_max'),
        sa.CheckConstraint('min_score >= 0 AND min_score <= 100', name='ck_result_grading_band_min_score_range'),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('school_id', 'grade', name='uq_result_grading_band_school_grade'),
    )

    # 2. Create school_result_configurations table
    op.create_table(
        'school_result_configurations',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('pass_mark', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint('pass_mark >= 0 AND pass_mark <= 100', name='ck_school_result_configuration_pass_mark_range'),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('school_id', name='uq_school_result_configuration_school_id'),
    )

    # 3. Seed manage_result_settings permission and assign to PRINCIPAL and ICT_ADMIN
    bind = op.get_bind()

    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
        sa.column('description', sa.String),
    )
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    perm_id = bind.execute(
        sa.select(permissions_table.c.id).where(
            permissions_table.c.name == 'manage_result_settings'
        )
    ).scalar()

    if perm_id is None:
        bind.execute(
            permissions_table.insert().values(
                name='manage_result_settings',
                description='Manage school result configuration, pass mark, and score grading system.',
            )
        )
        perm_id = bind.execute(
            sa.select(permissions_table.c.id).where(
                permissions_table.c.name == 'manage_result_settings'
            )
        ).scalar()

    role_rows = bind.execute(
        sa.select(roles_table.c.id, roles_table.c.name).where(
            roles_table.c.name.in_(['PRINCIPAL', 'ICT_ADMIN'])
        )
    ).fetchall()

    for role_id, _ in role_rows:
        existing_rp = bind.execute(
            sa.select(role_permissions_table.c.id).where(
                sa.and_(
                    role_permissions_table.c.role_id == role_id,
                    role_permissions_table.c.permission_id == perm_id,
                )
            )
        ).first()
        if not existing_rp:
            bind.execute(
                role_permissions_table.insert().values(
                    role_id=role_id,
                    permission_id=perm_id,
                )
            )


def downgrade():
    # 1. Remove manage_result_settings role mappings for PRINCIPAL/ICT_ADMIN, and delete permission if unreferenced
    bind = op.get_bind()

    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    perm_id = bind.execute(
        sa.select(permissions_table.c.id).where(
            permissions_table.c.name == 'manage_result_settings'
        )
    ).scalar()

    if perm_id is not None:
        role_ids = [
            row[0]
            for row in bind.execute(
                sa.select(roles_table.c.id).where(
                    roles_table.c.name.in_(['PRINCIPAL', 'ICT_ADMIN'])
                )
            ).fetchall()
        ]

        if role_ids:
            bind.execute(
                role_permissions_table.delete().where(
                    sa.and_(
                        role_permissions_table.c.permission_id == perm_id,
                        role_permissions_table.c.role_id.in_(role_ids),
                    )
                )
            )

        remaining_mappings = bind.execute(
            sa.select(role_permissions_table.c.id).where(
                role_permissions_table.c.permission_id == perm_id
            )
        ).first()

        if remaining_mappings is None:
            bind.execute(
                permissions_table.delete().where(
                    permissions_table.c.id == perm_id
                )
            )

    # 2. Drop result tables
    op.drop_table('school_result_configurations')
    op.drop_table('result_grading_bands')
