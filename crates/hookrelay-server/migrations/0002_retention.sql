-- Old events are found by age, and deleting one looks up its deliveries. Without the
-- second index, SQLite reads the whole deliveries table for every deleted event.
CREATE INDEX IF NOT EXISTS idx_events_created
    ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_deliveries_event
    ON deliveries(event_id);
