import numpy as np
import plotly.express as px
import plotly.graph_objects as go

COLORS = {"NORMAL": "#22d3ee", "ATTACK": "#f43f5e", "normal": "#22d3ee", "attack": "#f43f5e",
          "DoS": "#f43f5e", "Probe": "#fbbf24", "R2L": "#a78bfa", "U2R": "#fb923c",
          "Critical": "#e11d48", "High": "#fb923c", "Medium": "#fbbf24", "Low": "#60a5fa"}


def style(fig, title=None, height=340):
    fig.update_layout(template="plotly_dark", height=height, title=title,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      margin=dict(l=10, r=10, t=50 if title else 20, b=10))
    return fig


def donut(counts, title):
    fig = go.Figure(go.Pie(labels=list(counts.index), values=list(counts.values), hole=0.62,
                           marker_colors=[COLORS.get(i, "#64748b") for i in counts.index], sort=False))
    return style(fig, title)


def bars(counts, title, log=False):
    fig = go.Figure(go.Bar(x=[str(i) for i in counts.index], y=list(counts.values),
                           marker_color=[COLORS.get(i, "#38bdf8") for i in counts.index],
                           text=[f"{v:,}" for v in counts.values], textposition="outside",
                           cliponaxis=False))
    if log:      # start at 1 so bar heights are not exaggerated
        fig.update_yaxes(type="log", range=[0, np.log10(max(max(counts.values), 10)) * 1.12])
    return style(fig, title)


def confusion(cm, classes, normalize=False):
    z = cm / cm.sum(axis=1, keepdims=True).clip(min=1) if normalize else cm
    fig = px.imshow(z, x=classes, y=classes, text_auto=".1%" if normalize else "d",
                    color_continuous_scale="Blues",
                    labels=dict(x="Predicted", y="Actual", color="Share" if normalize else "Count"))
    return style(fig, "Confusion matrix", 420)


def roc(curves):
    fig = go.Figure()
    for name, (fpr, tpr, auc) in curves.items():
        fig.add_trace(go.Scatter(x=fpr, y=tpr, mode="lines", name=f"{name} (AUC {auc:.3f})"))
    fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", line=dict(dash="dash", color="#64748b"),
                             showlegend=False))
    fig.update_xaxes(title="False positive rate")
    fig.update_yaxes(title="True positive rate")
    fig.update_layout(legend=dict(x=.45, y=.05))
    return style(fig, "ROC curve", 420)
