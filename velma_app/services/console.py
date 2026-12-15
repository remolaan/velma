"""Request-scoped access to the SQLite-backed page payloads.

Every page builds the same shapes the legacy renderers expect, but the data is
read from the imported read model instead of the analysis JSON files.
"""
from __future__ import annotations

import sqlite3
from typing import Any

from . import data
from .legacy import charts, refine, story as story_lib, trends, ui

# Reuse the existing page builders; they are pure functions over these payloads.
import velma_cases as cases_lib  # noqa: E402
import velma_web as web_lib  # noqa: E402


class Console:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._cache: dict[str, Any] = {}

    def _get(self, key: str, loader):
        if key not in self._cache:
            self._cache[key] = loader()
        return self._cache[key]

    @property
    def run_id(self) -> int | None:
        return data.run_id(self.conn)

    def research(self) -> dict[str, Any]:
        return self._get("research", lambda: data.research(self.conn))

    def metrics(self) -> dict[str, Any]:
        return self._get("metrics", lambda: data.metrics(self.conn))

    def stats(self) -> dict[str, Any]:
        return self._get("stats", lambda: data.stats(self.conn))

    def classification(self) -> dict[str, Any] | None:
        return self._get("classification", lambda: data.classification_payload(self.conn))

    def behavior(self) -> dict[str, Any] | None:
        return self._get("behavior", lambda: data.behavior_payload(self.conn))

    def correlation(self) -> dict[str, Any] | None:
        return self._get("correlation", lambda: data.correlation_payload(self.conn))

    def models(self) -> dict[str, Any] | None:
        return self._get("models", lambda: data.models_payload(self.conn))

    def story(self) -> dict[str, Any] | None:
        return self._get("story", lambda: data.story_payload(self.conn))

    def events(self) -> dict[str, list[list[Any]]]:
        return self._get("events", lambda: data.events_payload(self.conn))

    def source(self, src: str) -> dict[str, Any] | None:
        return data.source_payload(self.conn, src)

    # --- page wrappers -------------------------------------------------

    def page_home(self) -> str:
        return web_lib.layout(
            "Triage", ui.home(
                self.research(), self.correlation(), self.behavior(), self.classification()
            ), "home"
        )

    def page_overview(self) -> str:
        return web_lib.page_overview(
            self.research(), self.metrics(), self.stats(), self.classification()
        )

    def page_traffic(self) -> str:
        return web_lib.page_traffic(self.research(), self.stats())

    def page_timeline(self) -> str:
        return web_lib.page_timeline(self.research(), self.stats())

    def page_sources(self) -> str:
        return web_lib.page_sources(self.research())

    def page_source(self, src: str, query: dict[str, list[str]]) -> str | None:
        research = self.research()
        if not any(item["src"] == src for item in research["dossiers"]):
            return None
        body = web_lib.page_source(
            research, self.events(), src, query, self.classification(), self.behavior()
        )
        return self._source_header(body, research, src, "source")

    def page_campaigns(self) -> str:
        return web_lib.page_campaigns(self.research())

    def page_matrix(self) -> str:
        return web_lib.page_matrix(self.research())

    def page_behavior(self) -> str:
        return web_lib.page_behavior(self.behavior())

    def page_investigate_index(self, q: str = "") -> str:
        return web_lib.page_hunt_index(
            self.behavior(), self.events(), self.classification(), q
        )

    def page_investigate(
        self, src: str, query: dict[str, list[str]] | None = None
    ) -> str | None:
        page = web_lib.page_investigate(
            self.research(), self.behavior(), self.events(), src,
            self.classification(), query,
        )
        return self._source_header(page, self.research(), src, "investigate")

    def page_case(self, src: str) -> str | None:
        behavior = self.behavior()
        case = next(
            (item for item in (behavior or {}).get("cases", []) if item["src"] == src),
            None,
        )
        if case is None:
            return None
        body = web_lib.page_case(behavior, src, self.classification())
        return self._source_header(body, self.research(), src, "case")

    def page_events(self, query: dict[str, list[str]]) -> str:
        return web_lib.page_events(
            self.research(), self.events(), query, self.stats()
        )

    def page_classification(self, query: dict[str, list[str]]) -> str:
        return web_lib.page_classification(self.classification(), query)

    def page_ml(self) -> str:
        return web_lib.page_ml(self.metrics(), self.behavior())

    def page_models(self) -> str:
        body = refine.models(self.models())
        body += "<h2>How the models work</h2>" + web_lib.ml_body(
            self.metrics(), self.behavior()
        )
        return web_lib.layout("Models", body, "models")

    def page_trends(self) -> str:
        return web_lib.layout("Trends", trends.page(self.correlation()), "trends")

    def page_correlation(self) -> str:
        return web_lib.page_correlation(
            "", self.research(), self.correlation()
        )

    def page_reports(self, data_dir: str) -> str:
        return web_lib.page_reports(
            data_dir,
            self.research(),
            self.correlation(),
            data.report_files(self.conn, data_dir, self.run_id),
        )

    def page_story_index(self) -> str:
        return web_lib.layout(
            "Attack story", story_lib.index(self.story()), "story"
        )

    def page_story(self, src: str) -> str | None:
        payload = self.story()
        body = story_lib.story(payload, src)
        if body is None:
            return None
        page = web_lib.layout("Attack story", body, "story")
        return self._source_header(page, self.research(), src, "story")

    # --- helpers -------------------------------------------------------

    def _prediction(self, src: str) -> dict[str, Any] | None:
        from ..repo import classification

        return classification.get_prediction(self.conn, self.run_id, src)

    def _source_header(
        self, page: str, research: dict[str, Any], src: str, current: str
    ) -> str:
        stories = (self.story() or {}).get("sources", {})
        return web_lib.with_source_header(
            None,
            research,
            page,
            src,
            current,
            stories=stories,
            behavior=self.behavior(),
        )
