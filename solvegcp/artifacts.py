"Artifact Registry read-only inspectors for Python/Docker repositories, packages, and versions."
# - order: 7
# - title: Artifact Registry

import asyncio
from urllib.parse import quote, unquote
from .models import Resource, ResultList

__all__ = ['repositories', 'packages', 'versions', 'GROUP_OPS']

_AR_BASE = 'https://artifactregistry.googleapis.com/v1'

async def repositories(api, projects=None, location: str = '-', max_items: int = 200) -> ResultList:
    "List Artifact Registry repositories across projects with format, mode, size, and URI."
    async def _one(pid):
        locs = [location] if location != '-' else [x['locationId'] for x in await api.paginate('GET', f'{_AR_BASE}/projects/{pid}/locations', 'locations', max_items=200, allow_404=True) if x.get('locationId')]
        sem = asyncio.Semaphore(api.max_concurrency)
        async def _loc(loc):
            async with sem: return await api.paginate('GET', f'{_AR_BASE}/projects/{pid}/locations/{loc}/repositories', 'repositories', max_items=max_items, allow_404=True)
        raws = [r for batch in await asyncio.gather(*[_loc(l) for l in locs]) for r in batch]
        out = []
        for r in raws:
            full = r.get('name', '')
            parts = full.split('/')
            loc = parts[3] if len(parts) > 3 else location
            out.append(Resource(kind='ArtifactRepo', name=parts[-1], full_name=full, project=pid, location=loc,
                format=r.get('format', ''), mode=r.get('mode', ''), size_mb=round(int(r.get('sizeBytes', 0)) / 1048576, 2),
                registry_uri=r.get('registryUri') or f"{loc}-{r.get('format', '').lower()}.pkg.dev/{pid}/{parts[-1]}", labels=r.get('labels') or {}, state='ACTIVE', raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Repository', 'name'), ('Project', 'project'), ('Location', 'location'), ('Format', 'format'),
        ('Mode', 'mode'), ('Size MB', 'size_mb'), ('URI', 'registry_uri')]
    return ResultList(items, cols=cols, title='Artifact Registry Repositories', warnings=warns)

async def packages(api, project: str, repository: str, location: str = 'europe-west3', max_items: int = 200) -> ResultList:
    "List packages inside an Artifact Registry repository."
    url = f'{_AR_BASE}/projects/{project}/locations/{location}/repositories/{repository}/packages'
    raws = await api.paginate('GET', url, 'packages', max_items=max_items, allow_404=True)
    items = [Resource(kind='ArtifactPackage', name=unquote(r.get('name', '').split('/')[-1]), full_name=r.get('name', ''),
        project=project, location=location, repository=repository, created=r.get('createTime', ''),
        updated=r.get('updateTime', ''), state='ACTIVE', raw=r) for r in raws]
    cols = [('Package', 'name'), ('Repository', 'repository'), ('Location', 'location'), ('Updated', 'updated')]
    return ResultList(items, cols=cols, title=f'Packages in {project}/{repository}')

async def versions(api, project: str, repository: str, package: str, location: str = 'europe-west3', max_items: int = 100) -> ResultList:
    "List versions of a package inside an Artifact Registry repository."
    pkg = quote(package, safe='')
    url = f'{_AR_BASE}/projects/{project}/locations/{location}/repositories/{repository}/packages/{pkg}/versions'
    raws = await api.paginate('GET', url, 'versions', params={'view': 'BASIC'}, max_items=max_items, allow_404=True)
    items = [Resource(kind='ArtifactVersion', name=unquote(r.get('name', '').split('/')[-1]), full_name=r.get('name', ''),
        project=project, location=location, repository=repository, package=package, created=r.get('createTime', ''),
        updated=r.get('updateTime', ''), tags=[t.get('name', '').split('/')[-1] for t in r.get('relatedTags', []) or []],
        state='ACTIVE', raw=r) for r in raws]
    cols = [('Version', 'name'), ('Package', 'package'), ('Tags', lambda r: ', '.join(r.tags) or '-'), ('Updated', 'updated')]
    return ResultList(items, cols=cols, title=f'Versions of {package} in {repository}')

GROUP_OPS = dict(repos=repositories, packages=packages, versions=versions)
