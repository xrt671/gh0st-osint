import { useNavigate } from "@tanstack/react-router";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { useUiStore } from "../../app/ui-store";
import { useI18n } from "../../i18n";
import { useCreateInvestigation } from "../../lib/queries";
import { InvestigationForm } from "./InvestigationForm";

const SECTION = SECTIONS[1];

export function NewInvestigationPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const setActive = useUiStore((s) => s.setActiveInvestigation);
  const create = useCreateInvestigation();

  return (
    <div className="mx-auto max-w-2xl px-10 py-10">
      <PageHeader section={SECTION} />
      <InvestigationForm
        initial={{ name: "", objective: "", description: "", opsecProfile: "standard" }}
        submitLabel={t("inv.new.submit")}
        submittingLabel={t("inv.new.creating")}
        submitting={create.isPending}
        error={create.error}
        onSubmit={(values) =>
          create.mutate(values, {
            onSuccess: (created) => {
              setActive(created.id);
              void navigate({
                to: "/investigations/$investigationId",
                params: { investigationId: created.id },
              });
            },
          })
        }
      />
    </div>
  );
}
