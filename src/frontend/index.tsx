import React from 'react';
import ForgeReconciler, { Box, Spinner, Stack, Text, useProductContext } from '@forge/react';
import { CommandCenter } from './CommandCenter';
import { ThreatPanel } from './ThreatPanel';

const App: React.FC = () => {
  const context = useProductContext();

  if (!context) {
    return (
      <Box padding="space.200">
        <Stack space="space.100" alignInline="center">
          <Spinner size="medium" label="Initializing AegisFlow context" />
          <Text size="small" color="color.text.subtlest">
            Connecting to Atlassian Forge context...
          </Text>
        </Stack>
      </Box>
    );
  }

  const isCommandCenter =
    context.moduleKey === 'aegisflow-command-center' ||
    context.extension?.type === 'jira:projectPage';

  return isCommandCenter ? (
    <CommandCenter context={context} />
  ) : (
    <ThreatPanel context={context} />
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
