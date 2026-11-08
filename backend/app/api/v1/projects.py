from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.db.tables import ProjectTable
from app.models.project import Project, ProjectCreate

router = APIRouter()


@router.get("", response_model=list[Project])
async def list_projects(
    db: AsyncSession = Depends(get_db),
) -> list[Project]:
    """List all projects ordered by creation date descending."""
    result = await db.execute(
        select(ProjectTable).order_by(ProjectTable.created_at.desc())
    )
    records = result.scalars().all()
    return [Project.model_validate(r) for r in records]


@router.post("", response_model=Project, status_code=status.HTTP_201_CREATED)
async def create_project(
    payload: ProjectCreate,
    db: AsyncSession = Depends(get_db),
) -> Project:
    """Create a new project."""
    record = ProjectTable(
        name=payload.name,
        description=payload.description,
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    return Project.model_validate(record)


@router.get("/{project_id}", response_model=Project)
async def get_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> Project:
    """Get project details by UUID."""
    record = await db.get(ProjectTable, project_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )
    return Project.model_validate(record)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Delete a project and its associated scans/findings."""
    record = await db.get(ProjectTable, project_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )
    await db.delete(record)
    await db.commit()
