import { Link } from "@tanstack/react-router";
import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { openViewWindow } from "../../lib/engine";
import { GraphPanel } from "./GraphPanel";

const SECTION = SECTIONS[10];

export function GraphPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="flex h-full flex-col px-8 pt-8">
      <PageHeader
        section={SECTION}
        actions={
          <Button
            icon={<ExternalLink aria-hidden className="size-4" />}
            onClick={async () => setError(await openViewWindow("graph"))}
          >
            {t("section.openDetached")}
          </Button>
        }
      />
      <div className="mb-3 space-y-2">
        <p className="text-[12px] text-text-muted">{t("graph.basic")}</p>
        {error && <Notice tone="error">{error}</Notice>}
      </div>
      <div className="mb-8 min-h-[420px] flex-1 overflow-hidden rounded-md border border-border">
        {active ? (
          <GraphPanel investigationId={active.id} />
        ) : (
          <p className="p-6 text-[13px] text-text-muted">
            {t("graph.needInvestigation")}{" "}
            <Link to="/investigations" className="underline">
              {t("domain.goInvestigations")}
            </Link>
          </p>
        )}
      </div>
    </div>
  );
}
