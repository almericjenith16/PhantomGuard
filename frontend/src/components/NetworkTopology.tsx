import React, { useEffect, useRef } from 'react';
import * as d3 from 'd3';
import { TopologyLink, TopologyNode } from '../types';

interface NetworkTopologyProps {
  nodes: TopologyNode[];
  links: TopologyLink[];
}

const NODE_COLORS: Record<string, string> = {
  threat: '#f43f5e',
  alert: '#f59e0b',
  defending: '#06b6d4',
  trap: '#a855f7',
  armed: '#8b5cf6',
  active: '#10b981',
  normal: '#38bdf8',
};

export const NetworkTopology: React.FC<NetworkTopologyProps> = ({ nodes, links }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || !nodes.length) return;

    const width = 720;
    const height = 360;
    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    type SimNode = TopologyNode & d3.SimulationNodeDatum;
    const simNodes: SimNode[] = nodes.map((n) => ({ ...n }));
    const simLinks = links.map((l) => ({ ...l }));

    const simulation = d3
      .forceSimulation<SimNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<SimNode, d3.SimulationLinkDatum<SimNode>>(simLinks as never)
          .id((d) => d.id)
          .distance(115),
      )
      .force('charge', d3.forceManyBody().strength(-360))
      .force('center', d3.forceCenter(width / 2, height / 2));

    const linkSelection = svg
      .append('g')
      .selectAll('line')
      .data(simLinks)
      .enter()
      .append('line')
      .attr('stroke', '#1e3a5f')
      .attr('stroke-width', 1.6)
      .attr('stroke-dasharray', '4,3');

    const nodeGroup = svg
      .append('g')
      .selectAll('g')
      .data(simNodes)
      .enter()
      .append('g')
      .style('cursor', 'grab')
      .call(
        d3
          .drag<SVGGElement, SimNode>()
          .on('start', (event, d) => {
            if (!event.active) simulation.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
          })
          .on('drag', (event, d) => {
            d.fx = event.x;
            d.fy = event.y;
          })
          .on('end', (event, d) => {
            if (!event.active) simulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
          }),
      );

    nodeGroup
      .append('circle')
      .attr('r', (d) => (d.type === 'ai_core' ? 20 : 14))
      .attr('fill', '#091224')
      .attr('stroke', (d) => NODE_COLORS[d.status] || '#38bdf8')
      .attr('stroke-width', 2.4);

    nodeGroup
      .append('circle')
      .attr('r', 5)
      .attr('fill', (d) => NODE_COLORS[d.status] || '#38bdf8');

    nodeGroup
      .append('text')
      .attr('dy', 28)
      .attr('text-anchor', 'middle')
      .attr('fill', '#cbd5e1')
      .attr('font-size', '10px')
      .attr('font-weight', '600')
      .text((d) => d.label);

    simulation.on('tick', () => {
      linkSelection
        .attr('x1', (d) => ((d.source as unknown) as SimNode).x || 0)
        .attr('y1', (d) => ((d.source as unknown) as SimNode).y || 0)
        .attr('x2', (d) => ((d.target as unknown) as SimNode).x || 0)
        .attr('y2', (d) => ((d.target as unknown) as SimNode).y || 0);

      nodeGroup.attr('transform', (d) => {
        const cx = Math.max(40, Math.min(width - 40, d.x || width / 2));
        const cy = Math.max(32, Math.min(height - 38, d.y || height / 2));
        return `translate(${cx},${cy})`;
      });
    });

    return () => {
      simulation.stop();
    };
  }, [nodes, links]);

  return (
    <div className="w-full rounded-xl bg-[#040812] border border-slate-800/80 p-2">
      <svg ref={svgRef} viewBox="0 0 720 360" className="w-full h-auto" />
    </div>
  );
};
