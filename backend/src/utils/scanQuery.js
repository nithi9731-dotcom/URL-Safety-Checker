function buildScanListQuery({ baseFilter = {}, classification, search, page, limit, defaultLimit = 10 }) {
  const safePage = Math.max(1, parseInt(page, 10) || 1);
  const safeLimit = Math.min(50, Math.max(1, parseInt(limit, 10) || defaultLimit));
  const filter = { ...baseFilter };

  if (classification && ['Safe', 'Suspicious', 'Dangerous'].includes(classification)) {
    filter.classification = classification;
  }

  const trimmedSearch = (search || '').trim();
  if (trimmedSearch) {
    const escaped = trimmedSearch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    filter.originalUrl = { $regex: escaped, $options: 'i' };
  }

  return {
    filter,
    page: safePage,
    limit: safeLimit,
    skip: (safePage - 1) * safeLimit,
  };
}

module.exports = { buildScanListQuery };
