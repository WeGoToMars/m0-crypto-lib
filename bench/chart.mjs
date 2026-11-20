// Render benchmark panels as static SVG with the same data used by the receipts.
import { readFileSync } from "node:fs";
import * as echarts from "echarts";

const { title, subtitle, caption, implementations, panels } = JSON.parse(readFileSync(0, "utf8"));
const width = 728;
const panelHeight = 230;
const font = "Georgia, serif";
const ink = "#172033";
const lines = "#e5e7eb";
const escape = (s) => String(s).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const label = (x, y, value, size, bold = false) =>
    `<text x="${x}" y="${y}" font-size="${size}" font-weight="${bold ? 700 : 400}">${escape(value)}</text>`;
const format = new Intl.NumberFormat("en-US");

function panelSvg(panel) {
    const chart = echarts.init(null, null, {
        renderer: "svg", ssr: true, width, height: panelHeight,
    });
    const dataMax = Math.max(...panel.series.flatMap(({ points }) => points.map(point => point?.value ?? 0)));
    const headroom = dataMax * (panel.stacked ? 1.35 : 1.28);
    const magnitude = 10 ** Math.floor(Math.log10(headroom / 5));
    const interval = [1, 2, 2.5, 5, 10].map(n => n * magnitude).find(n => n >= headroom / 5);
    const labelSize = panel.series.length * panel.groups.length >= 18 ? 10 : 11;
    const axis = {
        type: "value",
        min: 0,
        max: panel.break_ ? panel.break_.max : Math.ceil(headroom / interval) * interval,
        splitNumber: 5,
        axisLabel: { fontSize: 12, formatter: (value) => format.format(value) },
        splitLine: { lineStyle: { color: lines } },
    };
    if (panel.break_) {
        axis.breaks = [{ start: panel.break_.start, end: panel.break_.end, gap: "5%" }];
        axis.breakArea = { zigzagAmplitude: 2, zigzagMinSpan: 12, zigzagMaxSpan: 12, itemStyle: { opacity: 0.8 } };
    } else {
        axis.interval = interval;
    }
    const series = panel.series.flatMap(({ name, color, points }) => {
        const segmentCount = Math.max(...points.map(point => point?.segments.length ?? 0));
        return Array.from({ length: segmentCount }, (_, segment) => ({
            name,
            type: "bar",
            stack: name,
            barMaxWidth: 29,
            barGap: "16%",
            itemStyle: { color: echarts.color.modifyAlpha(color, [1, 0.38, 0.18][segment]) },
            data: points.map((point) => {
                if (point?.segments[segment] == null) return null;
                const top = segment === point.segments.length - 1;
                return {
                    value: point.segments[segment],
                    label: {
                        show: top,
                        position: "top",
                        distance: 4,
                        fontSize: labelSize,
                        lineHeight: 13,
                        color: ink,
                        formatter: `${point.label}\n${point.ratio}×`,
                    },
                };
            }),
        }));
    });
    try {
        chart.setOption({
            animation: false,
            textStyle: { fontFamily: font, color: ink },
            grid: { top: 31, left: 67, right: 22, bottom: 35 },
            xAxis: {
                type: "category",
                data: panel.groups,
                axisTick: { show: false },
                axisLabel: { fontSize: 13, interval: 0 },
            },
            yAxis: axis,
            series,
        });
        return chart.renderToSVGString();
    } finally {
        chart.dispose();
    }
}

const captionSize = 11.5;
const margin = 22;

function wrapCaption(paragraph) {
    const lines = [];
    const measure = new echarts.graphic.Text({
        style: { fontFamily: font, fontSize: captionSize },
    });
    let line = "";
    for (const word of paragraph.trim().split(/\s+/)) {
        const candidate = line ? `${line} ${word}` : word;
        measure.setStyle("text", candidate);
        if (line && measure.getBoundingRect().width > width - 2 * margin) {
            lines.push(line);
            line = word;
        } else {
            line = candidate;
        }
    }
    if (line) lines.push(line);
    return lines;
}

const captionLines = caption.flatMap(wrapCaption);
const headerHeight = 119;
const stride = panelHeight + 43;
const height = headerHeight + stride * panels.length + 17 * captionLines.length + 14;
const elements = [
    `<rect width="100%" height="100%" fill="#fff"/>`,
    label(22, 31, title, 23, true),
    label(22, 53, subtitle, 13),
];
for (const [index, { name, color }] of implementations.entries()) {
    const x = 22 + (index % 3) * 220;
    const y = 75 + Math.floor(index / 3) * 19;
    elements.push(`<rect x="${x}" y="${y - 9}" width="12" height="9" fill="${color}"/>`,
        label(x + 18, y, name, 12.5));
}
for (const [index, panel] of panels.entries()) {
    const top = headerHeight + index * stride;
    if (index) elements.push(`<path d="M22 ${top - 14}H706" stroke="#cbd5e1"/>`);
    elements.push(label(22, top + 5, panel.title, 16, true),
        label(706, top + 5, panel.unit, 12).replace("<text ", '<text text-anchor="end" '));
    elements.push(panelSvg(panel).replace("<svg ", `<svg x="0" y="${top + 12}" `));
}
for (const [index, line] of captionLines.entries()) {
    elements.push(label(margin, headerHeight + panels.length * stride + 17 * index, line, captionSize));
}
console.log(`<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img">
<title>${escape(title)}</title>
<g fill="${ink}" font-family="${font}">${elements.join("\n")}</g>
</svg>`);
