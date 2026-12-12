// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Button, Stack, Stepper } from "@mantine/core";
import { IconArrowLeft, IconArrowRight } from "@tabler/icons-react";
import { notifications } from "@mantine/notifications";
import { getApiErrorMessage } from "../../hooks/useGateon";
import { usePlanPublish, usePublish } from "../../hooks/usePublish";
import { FormActions } from "../layout";
import { DomainStep } from "./DomainStep";
import { ServiceStep } from "./ServiceStep";
import { ReviewStep } from "./ReviewStep";
import { DoneStep } from "./DoneStep";
import { EMPTY_FORM, domainError, hostOf, serviceError, toPublishRequest, type PublishForm } from "./publishRequest";

const STEPS = { domain: 0, service: 1, review: 2, done: 3 } as const;

/**
 * Publish an app in one step (ADR 0115): a domain and where the app runs
 * become a route, a service, policies, a certificate and a DNS record, after
 * the operator has read exactly what will be created.
 */
export default function PublishAppWizard({ onClose }: { onClose: () => void }) {
  const [active, setActive] = useState<number>(STEPS.domain);
  const [form, setForm] = useState<PublishForm>(EMPTY_FORM);
  const plan = usePlanPublish();
  const publish = usePublish();
  const set = (patch: Partial<PublishForm>) => setForm((f) => ({ ...f, ...patch }));

  const host = hostOf(form.host);
  const domainOk = !!host && !domainError(form.host);
  const serviceProblem = serviceError(form);

  const review = () => {
    setActive(STEPS.review);
    plan.mutate(toPublishRequest(form));
  };
  const runPublish = () => {
    if (!plan.data) return;
    publish.mutate(
      { request: toPublishRequest(form), planHash: plan.data.planHash },
      {
        onSuccess: () => setActive(STEPS.done),
        // Nothing was changed. The plan may have, since it was read: read it again.
        onError: (err) => {
          notifications.show({ title: "Not published", message: getApiErrorMessage(err), color: "red" });
          plan.mutate(toPublishRequest(form));
        },
      },
    );
  };

  return (
    <Stack gap="xl">
      <Stepper active={active} size="sm" allowNextStepsSelect={false} onStepClick={(s) => s < active && active < STEPS.done && setActive(s)}>
        <Stepper.Step label="Domain" description="Where it lives">
          <DomainStep form={form} set={set} />
        </Stepper.Step>
        <Stepper.Step label="Service" description="Where the app runs">
          <ServiceStep form={form} set={set} />
        </Stepper.Step>
        <Stepper.Step label="Review" description="Check every step">
          <ReviewStep plan={plan.data} loading={plan.isPending} error={plan.error} onRetry={review} />
        </Stepper.Step>
        <Stepper.Step label="Done" description="Result">
          {publish.data && <DoneStep result={publish.data} />}
        </Stepper.Step>
      </Stepper>

      <FormActions>
        {active === STEPS.domain && (
          <>
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button rightSection={<IconArrowRight size={16} />} disabled={!domainOk} onClick={() => setActive(STEPS.service)}>
              Next: the app
            </Button>
          </>
        )}
        {active === STEPS.service && (
          <>
            <Button variant="default" leftSection={<IconArrowLeft size={16} />} onClick={() => setActive(STEPS.domain)}>
              Back
            </Button>
            <Button rightSection={<IconArrowRight size={16} />} disabled={!!serviceProblem} title={serviceProblem || undefined} onClick={review}>
              Review
            </Button>
          </>
        )}
        {active === STEPS.review && (
          <>
            <Button variant="default" leftSection={<IconArrowLeft size={16} />} onClick={() => setActive(STEPS.service)} disabled={publish.isPending}>
              Back
            </Button>
            <Button
              onClick={runPublish}
              loading={publish.isPending}
              disabled={!plan.data || plan.data.blockers.length > 0 || plan.isPending}
            >
              Publish {host}
            </Button>
          </>
        )}
        {active === STEPS.done && (
          <>
            {!publish.data?.ok && (
              <Button variant="default" leftSection={<IconArrowLeft size={16} />} onClick={review}>
                Back to review
              </Button>
            )}
            <Button onClick={onClose}>Done</Button>
          </>
        )}
      </FormActions>
    </Stack>
  );
}
