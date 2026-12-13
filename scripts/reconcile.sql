-- Reconciliation of the running lab: every balance must equal the sum of its
-- ledger entries, and every executed transfer must be one debit and one
-- credit of the same amount. Run with `make reconcile`.
\pset footer off
SET search_path = payproof;

SELECT a.number, u.username, a.balance,
       coalesce(sum(e.amount), 0) AS ledger_sum,
       CASE WHEN a.balance = coalesce(sum(e.amount), 0) THEN 'ok' ELSE 'MISMATCH' END AS check
FROM accounts a
JOIN users u ON u.id = a.owner_id
LEFT JOIN ledger_entries e ON e.account_id = a.id
GROUP BY a.id, a.number, u.username, a.balance
ORDER BY a.number;

SELECT t.status, count(*) AS transfers,
       count(*) FILTER (WHERE (SELECT count(*) FROM ledger_entries e WHERE e.transfer_id = t.id) = 2) AS with_two_entries,
       count(*) FILTER (WHERE (SELECT coalesce(sum(amount), 0) FROM ledger_entries e WHERE e.transfer_id = t.id) <> 0) AS unbalanced
FROM transfers t
GROUP BY t.status
ORDER BY t.status;
