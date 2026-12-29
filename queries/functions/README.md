# KQL functions

Reusable Log Analytics / Sentinel KQL functions. A `.kql` file here contains a complete query
expression that is deployed as a workspace `savedSearch` with a function alias.

| File | Function alias | Source tables | Purpose |
|---|---|---|---|
| `HDV_NormalizeWindowsEvent.kql` | `HDV_NormalizeWindowsEvent()` | `Event`, `SecurityEvent`, `WindowsEvent` | Normalises the three Windows event shapes into one stable column set for detections |

## `HDV_NormalizeWindowsEvent()`

Output columns: `TimeGenerated`, `Computer`, `EventID`, `SourceTable`, `EventLog`, `Provider`,
`SubjectUserSid`, `SubjectUserName`, `SubjectDomainName`, `SubjectLogonId`, `TargetUserName`,
`TargetDomainName`, `TargetSid`, `TargetUserSid`, `MemberName`, `MemberSid`, `LogonType`,
`IpAddress`, `TargetLogonId`, `AccessMask`, `ObjectType`, `Properties`, `ServiceName`,
`TicketEncryptionType`, `TicketOptions`.

Shape handling:

- `Event` (AMA / WEF lab path): `EventData` is XML; the XML `<Data Name="...">` items are read with
  `parse_xml` and `mv-apply` into a name/value map.
- `SecurityEvent`: native columns are mapped directly. `TicketEncryptionType` and `TicketOptions`
  are optional columns read with `column_ifexists`.
- `WindowsEvent`: fields are read from the dynamic `EventData` property.

## Deployment

Deployed to `law-hdv-lab-fr` as a workspace function (`savedSearch`) with:

```bash
az monitor log-analytics workspace saved-search create \
  -g rg-hdv-lab --workspace-name law-hdv-lab-fr \
  -n HDV_NormalizeWindowsEvent \
  --category HDV \
  --display-name "HDV - Normalize Windows events" \
  --fa HDV_NormalizeWindowsEvent \
  -q "$(cat queries/functions/HDV_NormalizeWindowsEvent.kql)" \
  -o none
```

The saved search is a workspace entity, not a repository content file; it is deployed manually
and verified by calling `HDV_NormalizeWindowsEvent()` in a Log Analytics query.
