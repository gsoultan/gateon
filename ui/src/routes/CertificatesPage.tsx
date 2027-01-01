// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useState, useEffect, useMemo } from 'react'
import { Card, Text, Stack, TextInput, Button, Group, Divider, Alert, Paper, ActionIcon, FileButton, Table, Tooltip, ScrollArea, Modal, Pagination, Box, Center, Badge, List, ThemeIcon, Textarea, Code, SimpleGrid } from '@mantine/core'
import { IconShieldLock, IconUpload, IconInfoCircle, IconPlus, IconCertificate, IconKey, IconTrash, IconPencil, IconAlertTriangle, IconCheck, IconBulb, IconClipboard, IconDotsVertical } from '@tabler/icons-react'
import { useDisclosure } from '@mantine/hooks'
import { useIsMobile } from "../hooks/useMobile"
import type { GlobalConfig, Certificate } from '../types/gateon'
import { apiFetch, getApiErrorMessage } from '../hooks/useGateon'
import { usePermissions } from '../hooks/usePermissions'
import { useGlobalConfigDraft } from '../hooks/useGlobalConfigDraft'
import { ConfirmDeleteModal } from '../components/ConfirmDelete'
import { PageHeader } from "../components/layout";
import { BuiltinCACaveat, BuiltinCAPicker } from "../components/BuiltinCAPicker";
import { ManagedBadge, byCertificateId } from "../components/ManagedCertificate";
import { useManagedCertificates } from "../hooks/usePublish";

// embedded: rendered as a tab of a page that already has a title, so only
// the description and the actions are shown.
export default function CertificatesPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { canUploadCerts } = usePermissions()
  const isMobile = useIsMobile()
  // Nothing may be saved until the gateway's config has been read: see
  // useGlobalConfigDraft for what saving the placeholder did.
  const { config, setConfig, status, loadError, retry } = useGlobalConfigDraft()
  const canEdit = canUploadCerts && status === 'loaded'
  const [pendingDelete, setPendingDelete] = useState<Certificate | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [savedOk, setSavedOk] = useState(false)
  const [uploading, setUploading] = useState<Record<string, boolean>>({})
  const [opened, { open, close }] = useDisclosure(false)
  const [pasteOpened, { open: openPaste, close: closePaste }] = useDisclosure(false)
  const [editingCert, setEditingCert] = useState<Certificate | null>(null)
  const [pastingField, setPastingField] = useState<'certFile' | 'keyFile' | 'caFile' | null>(null)
  const [pasteContent, setPasteContent] = useState('')

  const saveGatewayConfig = async (newConfig: GlobalConfig) => {
    setSaving(true)
    setError(null)
    setSavedOk(false)
    try {
      const res = await apiFetch("/v1/global", {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newConfig),
      })
      if (!res.ok) throw new Error(await res.text())
      setSavedOk(true)
      setTimeout(() => setSavedOk(false), 3000)
    } catch (e: unknown) {
      setError(getApiErrorMessage(e) || 'Failed to save configuration')
    } finally {
      setSaving(false)
    }
  }

  const handleUpload = async (field: 'certFile' | 'keyFile' | 'caFile', file: File | null) => {
    if (!file) return
    
    setUploading(prev => ({ ...prev, [field]: true }))
    
    const formData = new FormData()
    formData.append('file', file)
    
    try {
      const res = await apiFetch("/v1/certs/upload", {
        method: 'POST',
        body: formData,
      })
      
      if (!res.ok) throw new Error(await res.text())
      
      const data = await res.json()
      if (editingCert) {
        setEditingCert({ ...editingCert, [field]: data.path })
      }
    } catch (err: any) {
      setError(`Upload failed: ${err.message}`)
    } finally {
      setUploading(prev => ({ ...prev, [field]: false }))
    }
  }

  const handlePaste = async () => {
    if (!pastingField || !pasteContent) return
    
    setUploading(prev => ({ ...prev, [pastingField]: true }))
    
    try {
      const res = await apiFetch("/v1/certs/paste", {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          content: pasteContent, 
          type: pastingField === 'certFile' ? 'cert' : pastingField === 'keyFile' ? 'key' : 'ca' 
        }),
      })
      
      if (!res.ok) throw new Error(await res.text())
      
      const data = await res.json()
      if (editingCert) {
        setEditingCert({ ...editingCert, [pastingField]: data.path })
      }
      closePaste()
      setPasteContent('')
    } catch (err: any) {
      setError(`Paste failed: ${err.message}`)
    } finally {
      setUploading(prev => ({ ...prev, [pastingField]: false }))
    }
  }

  const handleSaveCert = () => {
    if (!editingCert) return
    
    let updatedCerts = [...(config.tls?.certificates || [])]
    const index = updatedCerts.findIndex(c => c.id === editingCert.id)
    
    if (index >= 0) {
      updatedCerts[index] = editingCert
    } else {
      updatedCerts.push(editingCert)
    }
    
    const updatedConfig = {
      ...config,
      tls: {
        ...(config.tls || { enabled: false }),
        certificates: updatedCerts
      }
    }
    
    setConfig(updatedConfig)
    saveGatewayConfig(updatedConfig)
    close()
  }

  const removeCertificate = (id: string) => {
    const updatedCerts = (config.tls?.certificates || []).filter(c => c.id !== id)
    const updatedConfig = {
      ...config,
      tls: {
        ...(config.tls || { enabled: false }),
        certificates: updatedCerts
      }
    }
    setConfig(updatedConfig)
    saveGatewayConfig(updatedConfig)
  }

  const startAdd = () => {
    setEditingCert({ id: crypto.randomUUID(), name: '', certFile: '', keyFile: '', caFile: '' })
    open()
  }

  const startEdit = (cert: Certificate) => {
    setEditingCert({ ...cert })
    open()
  }

  const certificates = config.tls?.certificates || []
  // Entries the gateway obtained and renews itself; the list still shows
  // every entry if this fails to load, only without the markers.
  const { data: managedList } = useManagedCertificates()
  const managed = useMemo(() => byCertificateId(managedList), [managedList])
  const emptyText =
    status === 'loaded' ? 'No certificates configured' : status === 'loading' ? 'Loading certificates…' : 'Unavailable until the certificates load.'
  const PAGE_SIZE = 10
  const [page, setPage] = useState(1)
  const paginatedCerts = useMemo(() => {
    const start = (page - 1) * PAGE_SIZE
    return certificates.slice(start, start + PAGE_SIZE)
  }, [certificates, page])
  const totalPages = Math.max(1, Math.ceil(certificates.length / PAGE_SIZE))
  useEffect(() => {
    if (page > totalPages && totalPages > 0) setPage(totalPages)
  }, [certificates.length, totalPages, page])

  return (
    <Stack gap="xl">
      <PageHeader
        title="Certificates"
        variant={embedded ? "section" : "page"}
        description="Manage SSL/TLS certificates for your domains."
        actions={
          canUploadCerts && (
            <Button leftSection={<IconPlus size={16} />} onClick={startAdd} fullWidth={isMobile} disabled={!canEdit}>Add Certificate</Button>
          )
        }
      />

      {status === 'failed' && (
        <Alert color="red" variant="light" radius="md" icon={<IconAlertTriangle size={16} />} title="Certificates could not be loaded">
          <Stack gap="xs">
            <Text size="sm">
              {loadError || 'The gateway did not answer.'} Adding and removing certificates is disabled until they
              load, so an empty list cannot be saved over the gateway's TLS settings.
            </Text>
            <Group>
              <Button size="xs" variant="light" color="red" onClick={retry}>Retry</Button>
            </Group>
          </Stack>
        </Alert>
      )}

      <Alert icon={<IconInfoCircle size={16} />} color="brand" variant="light" radius="md">
        Certificates managed here can be used across multiple routes or assigned to entryPoints.
      </Alert>

      <Card withBorder padding={isMobile ? 'sm' : 0} radius="lg" shadow="xs">
        {isMobile ? (
          <Stack gap="md">
            {certificates.length === 0 ? (
               <Center py="xl">
                 <Text c="dimmed">{emptyText}</Text>
               </Center>
            ) : (
              paginatedCerts.map((cert) => (
                <Card key={cert.id} withBorder radius="md" p="md">
                  <Stack gap="xs">
                    <Group justify="space-between" align="flex-start">
                      <Group gap="sm" wrap="nowrap">
                        <IconCertificate size={20} color="var(--mantine-color-blue-6)" />
                        <Stack gap={0}>
                          <Group gap="xs">
                            <Text fw={600} size="sm">{cert.name}</Text>
                            <ManagedBadge managed={managed.get(cert.id)} />
                          </Group>
                          {cert.validation?.warnings && cert.validation.warnings.length > 0 && (
                            <Group gap={4}>
                              <IconAlertTriangle size={12} color="var(--mantine-color-orange-6)" />
                              <Text size="xs" c="orange.6" fw={600}>{cert.validation.warnings.length} issues</Text>
                            </Group>
                          )}
                        </Stack>
                      </Group>
                      {canUploadCerts && (
                        <Group gap={4}>
                          <ActionIcon variant="subtle" color="brand" onClick={() => startEdit(cert)} aria-label={`Edit certificate ${cert.name || cert.id}`}>
                            <IconPencil size={16} />
                          </ActionIcon>
                          <ActionIcon variant="subtle" color="red" onClick={() => setPendingDelete(cert)} aria-label={`Remove certificate ${cert.name || cert.id}`}>
                            <IconTrash size={16} />
                          </ActionIcon>
                        </Group>
                      )}
                    </Group>
                    <Divider variant="dashed" />
                    <SimpleGrid cols={1} spacing={4}>
                       <Box>
                         <Text size="xs" c="dimmed" fw={600}>Cert File</Text>
                         <Text size="xs" ff="monospace" truncate>{cert.certFile}</Text>
                       </Box>
                       <Box>
                         <Text size="xs" c="dimmed" fw={600}>Key File</Text>
                         <Text size="xs" ff="monospace" truncate>{cert.keyFile}</Text>
                       </Box>
                       {cert.caFile && (
                         <Box>
                           <Text size="xs" c="dimmed" fw={600}>CA File</Text>
                           <Text size="xs" ff="monospace" truncate>{cert.caFile}</Text>
                         </Box>
                       )}
                    </SimpleGrid>
                  </Stack>
                </Card>
              ))
            )}
          </Stack>
        ) : (
          <ScrollArea>
            <Table verticalSpacing="md" horizontalSpacing="xl" highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Certificate File</Table.Th>
                  <Table.Th>Key File</Table.Th>
                  <Table.Th>CA File</Table.Th>
                  <Table.Th style={{ width: 100 }}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {certificates.length === 0 ? (
                  <Table.Tr>
                    <Table.Td colSpan={5}>
                      <Center py="xl">
                        <Text c="dimmed">{emptyText}</Text>
                      </Center>
                    </Table.Td>
                  </Table.Tr>
                ) : (
                  paginatedCerts.map((cert) => (
                    <Table.Tr key={cert.id}>
                      <Table.Td>
                        <Group gap="sm">
                          <IconCertificate size={16} color="var(--mantine-color-blue-6)" />
                          <Stack gap={0}>
                            <Group gap="xs">
                              <Text fw={600}>{cert.name}</Text>
                              <ManagedBadge managed={managed.get(cert.id)} />
                            </Group>
                            {cert.validation?.warnings && cert.validation.warnings.length > 0 && (
                              <Group gap={4}>
                                <IconAlertTriangle size={12} color="var(--mantine-color-orange-6)" />
                                <Text size="xs" c="orange.6" fw={500}>{cert.validation.warnings.length} issues</Text>
                              </Group>
                            )}
                          </Stack>
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" ff="monospace" c="dimmed">{cert.certFile}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" ff="monospace" c="dimmed">{cert.keyFile}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" ff="monospace" c="dimmed">{cert.caFile || '—'}</Text>
                      </Table.Td>
                      <Table.Td>
                        {canUploadCerts && (
                          <Group gap="xs" justify="flex-end">
                            <Tooltip label="Edit">
                              <ActionIcon variant="subtle" color="brand" onClick={() => startEdit(cert)} aria-label={`Edit certificate ${cert.name || cert.id}`}>
                                <IconPencil size={16} />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label="Remove">
                              <ActionIcon variant="subtle" color="red" onClick={() => setPendingDelete(cert)} aria-label={`Remove certificate ${cert.name || cert.id}`}>
                                <IconTrash size={16} />
                              </ActionIcon>
                            </Tooltip>
                          </Group>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  ))
                )}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
        {certificates.length > PAGE_SIZE && (
          <Box p="md" style={{ borderTop: '1px solid var(--mantine-color-default-border)' }}>
            <Group justify="space-between" align="center">
              <Text size="xs" c="dimmed">
                Showing {((page - 1) * PAGE_SIZE) + 1}–{Math.min(page * PAGE_SIZE, certificates.length)} of {certificates.length}
              </Text>
              <Pagination
                total={totalPages}
                value={page}
                onChange={setPage}
                size="sm"
                radius="md"
              />
            </Group>
          </Box>
        )}
      </Card>

      <Modal opened={opened} onClose={close} title={editingCert && certificates.some((c) => c.id === editingCert.id) ? 'Edit Certificate' : 'Add Certificate'} radius="lg">
        <Stack gap="md">
          <TextInput 
            label="Friendly Name" 
            placeholder="Wildcard *.example.com" 
            value={editingCert?.name || ''} 
            onChange={(e) => editingCert && setEditingCert({ ...editingCert, name: e.currentTarget.value })}
            radius="md"
          />
          <TextInput 
            label="Certificate File (.crt, .pem)" 
            placeholder="certs/example.crt"
            value={editingCert?.certFile || ''} 
            onChange={(e) => editingCert && setEditingCert({ ...editingCert, certFile: e.currentTarget.value })} 
            radius="md" 
            leftSection={<IconCertificate size={16} />}
            rightSection={
              <Group gap={4} mr={4}>
                <Tooltip label="Paste Certificate">
                  <ActionIcon variant="subtle" color="brand" onClick={() => { setPastingField('certFile'); openPaste(); }} aria-label="Paste certificate">
                    <IconClipboard size={16} />
                  </ActionIcon>
                </Tooltip>
                <FileButton onChange={(f) => handleUpload('certFile', f)} accept=".pem,.crt,.cer">
                  {(props) => (
                    <Tooltip label="Upload Certificate">
                      <ActionIcon {...props} variant="subtle" loading={uploading['certFile']} aria-label="Upload certificate">
                        <IconUpload size={16} />
                      </ActionIcon>
                    </Tooltip>
                  )}
                </FileButton>
              </Group>
            }
          />
          <TextInput 
            label="Private Key File (.key, .pem)" 
            placeholder="certs/example.key"
            value={editingCert?.keyFile || ''} 
            onChange={(e) => editingCert && setEditingCert({ ...editingCert, keyFile: e.currentTarget.value })} 
            radius="md" 
            leftSection={<IconKey size={16} />}
            rightSection={
              <Group gap={4} mr={4}>
                <Tooltip label="Paste Private Key">
                  <ActionIcon variant="subtle" color="brand" onClick={() => { setPastingField('keyFile'); openPaste(); }} aria-label="Paste private key">
                    <IconClipboard size={16} />
                  </ActionIcon>
                </Tooltip>
                <FileButton onChange={(f) => handleUpload('keyFile', f)} accept=".pem,.key">
                  {(props) => (
                    <Tooltip label="Upload Private Key">
                      <ActionIcon {...props} variant="subtle" loading={uploading['keyFile']} aria-label="Upload private key">
                        <IconUpload size={16} />
                      </ActionIcon>
                    </Tooltip>
                  )}
                </FileButton>
              </Group>
            }
          />
          <TextInput 
            label="CA / Intermediate File (optional)" 
            description="Intermediates are appended to the served chain during SNI, so you don't need to pre-bundle a full-chain cert. Cloudflare's origin CAs are built in."
            placeholder="builtin:cloudflare-origin-ca-ecc or certs/ca.pem"
            value={editingCert?.caFile || ''} 
            onChange={(e) => editingCert && setEditingCert({ ...editingCert, caFile: e.currentTarget.value })} 
            radius="md" 
            leftSection={<IconShieldLock size={16} />}
            rightSectionWidth={96}
            rightSection={
              <Group gap={4} mr={4} wrap="nowrap">
                <BuiltinCAPicker use="server-chain" onSelect={(ref) => editingCert && setEditingCert({ ...editingCert, caFile: ref })} />
                <Tooltip label="Paste CA Certificate">
                  <ActionIcon variant="subtle" color="brand" onClick={() => { setPastingField('caFile'); openPaste(); }} aria-label="Paste CA certificate">
                    <IconClipboard size={16} />
                  </ActionIcon>
                </Tooltip>
                <FileButton onChange={(f) => handleUpload('caFile', f)} accept=".pem,.crt,.cer">
                  {(props) => (
                    <Tooltip label="Upload CA Certificate">
                      <ActionIcon {...props} variant="subtle" loading={uploading['caFile']} aria-label="Upload CA certificate">
                        <IconUpload size={16} />
                      </ActionIcon>
                    </Tooltip>
                  )}
                </FileButton>
              </Group>
            }
          />
          <BuiltinCACaveat caFile={editingCert?.caFile || ""} />

          {editingCert?.validation && (
            <Stack gap="sm">
              <Divider label="Validation" labelPosition="center" />
              {editingCert.validation.warnings && editingCert.validation.warnings.length > 0 ? (
                <Alert color="orange" title="Security Warnings" icon={<IconAlertTriangle size={16} />} radius="md">
                  <List size="sm" withPadding>
                    {editingCert.validation.warnings.map((w, i) => (
                      <List.Item key={i}>{w}</List.Item>
                    ))}
                  </List>
                </Alert>
              ) : (
                <Alert color="green" title="Valid Certificate" icon={<IconCheck size={16} />} radius="md">
                  This certificate pair appears to be valid and meets security requirements.
                </Alert>
              )}

              {editingCert.validation.recommendedCiphers && editingCert.validation.recommendedCiphers.length > 0 && (
                <Paper withBorder p="md" radius="md" bg="var(--mantine-color-blue-light)">
                  <Group gap="xs" mb="xs">
                    <IconBulb size={16} color="var(--mantine-color-blue-6)" />
                    <Text fw={600} size="sm">Recommended Cipher Suites</Text>
                  </Group>
                  <Text size="xs" mb="sm" c="dimmed">Use these in your TLS Options for optimal security and compatibility with this certificate:</Text>
                  <Stack gap={4}>
                    {editingCert.validation.recommendedCiphers.map((cipher) => (
                      <Code key={cipher} block style={{ fontSize: '10px' }}>{cipher}</Code>
                    ))}
                  </Stack>
                </Paper>
              )}
            </Stack>
          )}

          <Button onClick={handleSaveCert} radius="md" mt="md">Save Certificate</Button>
        </Stack>
      </Modal>

      <Modal opened={pasteOpened} onClose={closePaste} title={`Paste ${pastingField === 'keyFile' ? 'Private Key' : 'Certificate'}`} radius="lg">
        <Stack gap="md">
          <Textarea
            label="PEM Content"
            placeholder="-----BEGIN ...-----"
            minRows={10}
            maxRows={20}
            value={pasteContent}
            onChange={(e) => setPasteContent(e.currentTarget.value)}
            ff="monospace"
            size="xs"
            radius="md"
          />
          <Button onClick={handlePaste} loading={uploading[pastingField || '']} disabled={!pasteContent}>
            Confirm and Save
          </Button>
        </Stack>
      </Modal>

      <ConfirmDeleteModal
        target={pendingDelete ? { kind: 'certificate', name: pendingDelete.name || pendingDelete.id } : null}
        loading={saving}
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => {
          if (pendingDelete) removeCertificate(pendingDelete.id)
          setPendingDelete(null)
        }}
      />

      {error && <Text c="red" size="sm" fw={600}>{error}</Text>}
      {savedOk && <Text c="green" size="sm" fw={600}>Certificates updated successfully!</Text>}
    </Stack>
  )
}
