export default function StatCard({ label, value, subtitle, tone = 'default' }) {
  return (
    <div className={`card stat-card stat-${tone}`}>
      <span className="stat-label">{label}</span>
      <strong className="stat-value">{value}</strong>
      {subtitle && <span className="stat-subtitle">{subtitle}</span>}
    </div>
  );
}
