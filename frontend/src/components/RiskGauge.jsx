export default function RiskGauge({ score = 0, classification = 'Safe' }) {
  const clamped = Math.min(100, Math.max(0, Number(score) || 0));
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const toneClass =
    classification === 'Dangerous'
      ? 'tone-danger'
      : classification === 'Suspicious'
        ? 'tone-warning'
        : 'tone-safe';

  return (
    <div className={`risk-gauge ${toneClass}`}>
      <svg viewBox="0 0 140 140" className="gauge-svg" aria-label={`Risk score ${clamped} out of 100`}>
        <circle className="gauge-track" cx="70" cy="70" r={radius} strokeWidth="12" fill="none" />
        <circle
          className="gauge-progress"
          cx="70"
          cy="70"
          r={radius}
          strokeWidth="12"
          fill="none"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-score">{clamped}</span>
        <span className="gauge-max">/ 100</span>
      </div>
    </div>
  );
}
