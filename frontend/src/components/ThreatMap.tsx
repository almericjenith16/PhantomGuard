import React, { useEffect, useRef } from 'react';
import * as d3 from 'd3';
import { ThreatArc } from '../types';

interface ThreatMapProps {
  arcs: ThreatArc[];
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#f43f5e',
  high: '#f59e0b',
  medium: '#38bdf8',
  low: '#10b981',
};

// Simplified continental polygon outlines for clean zero-external-fetch D3 geo map
const CONTINENTS: Array<Array<[number, number]>> = [
  // North America
  [[-165, 65], [-140, 70], [-95, 72], [-55, 52], [-75, 25], [-98, 16], [-115, 24], [-130, 50], [-165, 65]],
  // South America
  [[-80, 10], [-52, 5], [-35, -8], [-48, -32], [-68, -54], [-75, -42], [-80, -5], [-80, 10]],
  // Europe
  [[-10, 36], [5, 43], [10, 55], [28, 70], [50, 65], [45, 43], [22, 37], [-10, 36]],
  // Africa
  [[-17, 15], [-5, 35], [32, 31], [50, 11], [40, -15], [22, -35], [13, -22], [8, 4], [-17, 15]],
  // Asia
  [[45, 42], [60, 68], [135, 70], [170, 64], [142, 42], [122, 24], [102, 4], [78, 8], [56, 24], [45, 42]],
  // Australia
  [[114, -22], [132, -12], [152, -25], [146, -38], [116, -34], [114, -22]],
];

export const ThreatMap: React.FC<ThreatMapProps> = ({ arcs }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 760;
    const height = 340;
    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const projection = d3
      .geoNaturalEarth1()
      .scale(138)
      .translate([width / 2, height / 2 + 12]);

    const pathGen = d3.geoPath(projection);

    // Graticule grid
    const graticule = d3.geoGraticule10();
    svg
      .append('path')
      .datum(graticule)
      .attr('d', pathGen as never)
      .attr('fill', 'none')
      .attr('stroke', '#13223e')
      .attr('stroke-width', 0.6);

    // Continental landmass silhouettes
    CONTINENTS.forEach((coords) => {
      const geo = {
        type: 'Feature',
        geometry: { type: 'Polygon', coordinates: [coords] },
      };
      svg
        .append('path')
        .datum(geo as never)
        .attr('d', pathGen as never)
        .attr('fill', '#0d1930')
        .attr('stroke', '#1e3a5f')
        .attr('stroke-width', 1);
    });

    // CyberSentinel SOC HQ target coordinate (San Francisco / US West node)
    const hqCoords: [number, number] = [-122.4194, 37.7749];
    const hqPoint = projection(hqCoords);

    if (hqPoint) {
      svg
        .append('circle')
        .attr('cx', hqPoint[0])
        .attr('cy', hqPoint[1])
        .attr('r', 12)
        .attr('fill', 'rgba(6, 182, 212, 0.16)')
        .attr('stroke', '#06b6d4')
        .attr('stroke-width', 1.2);

      svg
        .append('circle')
        .attr('cx', hqPoint[0])
        .attr('cy', hqPoint[1])
        .attr('r', 4.5)
        .attr('fill', '#22d3ee');

      svg
        .append('text')
        .attr('x', hqPoint[0] + 10)
        .attr('y', hqPoint[1] + 4)
        .attr('fill', '#67e8f9')
        .attr('font-size', '10px')
        .attr('font-weight', '600')
        .text('SOC HQ');
    }

    // Attack vector arcs
    arcs.slice(0, 15).forEach((arc) => {
      const src = projection([arc.lon, arc.lat]);
      if (!src || !hqPoint) return;

      const color = SEVERITY_COLORS[arc.severity] || '#38bdf8';
      const midX = (src[0] + hqPoint[0]) / 2;
      const midY = Math.min(src[1], hqPoint[1]) - 42;

      const d = `M ${src[0]} ${src[1]} Q ${midX} ${midY} ${hqPoint[0]} ${hqPoint[1]}`;

      svg
        .append('path')
        .attr('d', d)
        .attr('fill', 'none')
        .attr('stroke', color)
        .attr('stroke-width', arc.severity === 'critical' ? 2 : 1.3)
        .attr('stroke-dasharray', '5,4')
        .attr('opacity', 0.82);

      svg
        .append('circle')
        .attr('cx', src[0])
        .attr('cy', src[1])
        .attr('r', 4.5)
        .attr('fill', color)
        .attr('stroke', '#050811')
        .attr('stroke-width', 1)
        .append('title')
        .text(`${arc.source_ip} (${arc.country}) — ${arc.title} [${arc.severity.toUpperCase()}]`);

      svg
        .append('text')
        .attr('x', src[0] + 6)
        .attr('y', src[1] - 5)
        .attr('fill', '#cbd5e1')
        .attr('font-size', '9px')
        .text(`${arc.country} (${arc.source_ip})`);
    });
  }, [arcs]);

  return (
    <div className="w-full overflow-hidden rounded-xl bg-[#040812] border border-slate-800/80 p-2">
      <svg ref={svgRef} viewBox="0 0 760 340" className="w-full h-auto" />
    </div>
  );
};
