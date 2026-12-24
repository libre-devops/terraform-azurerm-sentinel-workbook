output "workbook_ids_zipmap" {
  description = "Map of workbook name to { name, id }."
  value       = module.suite.workbook_ids_zipmap
}
