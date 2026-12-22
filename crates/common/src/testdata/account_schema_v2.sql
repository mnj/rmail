-- An account database as rMail wrote it with schema version 2 (three messages in
-- INBOX, all standard folders).
BEGIN TRANSACTION;
CREATE TABLE account_settings(
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            quota_bytes INTEGER
        , legal_hold INTEGER NOT NULL DEFAULT 0);
INSERT INTO "account_settings" VALUES(1,NULL,0);
CREATE TABLE compose_prefs(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
CREATE TABLE dav_collections(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            displayname TEXT,
            description TEXT,
            color TEXT,
            sort_order TEXT,
            timezone TEXT,
            components TEXT,
            sync_seq INTEGER NOT NULL DEFAULT 1,
            min_seq INTEGER NOT NULL DEFAULT 0, managed INTEGER NOT NULL DEFAULT 0,
            UNIQUE(kind, name)
        );
CREATE TABLE dav_objects(
            collection_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            uid TEXT,
            etag TEXT NOT NULL,
            data TEXT NOT NULL,
            component TEXT,
            start_at INTEGER,
            end_at INTEGER,
            modseq INTEGER NOT NULL,
            modified INTEGER NOT NULL,
            deleted INTEGER NOT NULL DEFAULT 0,
            schedule_tag TEXT, created_seq INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(collection_id, name),
            FOREIGN KEY(collection_id) REFERENCES dav_collections(id) ON DELETE CASCADE
        );
CREATE TABLE expunges(
            folder_id INTEGER NOT NULL,
            uid INTEGER NOT NULL,
            modseq INTEGER NOT NULL,
            PRIMARY KEY(folder_id, uid),
            FOREIGN KEY(folder_id) REFERENCES folders(id) ON DELETE CASCADE
        );
CREATE TABLE folders(
            id INTEGER PRIMARY KEY,
            name TEXT UNIQUE,
            path TEXT NOT NULL,
            special_use TEXT,
            subscribed INTEGER NOT NULL,
            uidvalidity INTEGER NOT NULL,
            uidnext INTEGER NOT NULL,
            highest_modseq INTEGER NOT NULL DEFAULT 1,
            new_generation INTEGER NOT NULL DEFAULT 0,
            cur_generation INTEGER NOT NULL DEFAULT 0,
            reconcile_count INTEGER NOT NULL DEFAULT 0,
            mailbox_id TEXT
        );
INSERT INTO "folders" VALUES(1,'INBOX','',NULL,1,1009911588,4,7,-4108030238994892936,3907498746253308244,1,'F3ec38156c614b6be7acd138a');
INSERT INTO "folders" VALUES(2,'Sent','.Sent','\Sent',1,341798823,1,1,0,0,0,'Ffc66a8d0d2ef0f2d06bcd6d1');
INSERT INTO "folders" VALUES(3,'Drafts','.Drafts','\Drafts',1,2751669164,1,1,0,0,0,'Fe16f6fef2515c3762b1ef36b');
INSERT INTO "folders" VALUES(4,'Trash','.Trash','\Trash',1,1281781909,1,1,0,0,0,'F98c80cdd3d1078ee1f838661');
INSERT INTO "folders" VALUES(5,'Junk','.Junk','\Junk',1,458573131,1,1,0,0,0,'F0e1569c248f09891c2da6533');
INSERT INTO "folders" VALUES(6,'Archive','.Archive','\Archive',1,2768592148,1,1,0,0,0,'F8f2082252e01a66af1ea613d');
CREATE TABLE jmap_changes(
            kind TEXT NOT NULL,
            object_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            created_seq INTEGER NOT NULL,
            props_seq INTEGER NOT NULL,
            destroyed INTEGER NOT NULL,
            changed_at INTEGER NOT NULL,
            PRIMARY KEY(kind, object_id)
        );
INSERT INTO "jmap_changes" VALUES('Mailbox','F3ec38156c614b6be7acd138a',27,1,2,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Mailbox','Ffc66a8d0d2ef0f2d06bcd6d1',4,3,4,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Mailbox','Fe16f6fef2515c3762b1ef36b',6,5,6,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Mailbox','F98c80cdd3d1078ee1f838661',8,7,8,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Mailbox','F0e1569c248f09891c2da6533',10,9,10,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Mailbox','F8f2082252e01a66af1ea613d',12,11,12,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Email','Mc79dd2a15e935add88429446',19,13,19,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Email','Meebd8ab2b9bdcda0c4ce501b',22,15,22,0,1797954115);
INSERT INTO "jmap_changes" VALUES('Email','Ma068e3985462d30b5b13ad4d',25,17,25,0,1797954115);
CREATE TABLE jmap_emails(
            email_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            received_at INTEGER NOT NULL,
            sent_at INTEGER,
            size INTEGER NOT NULL,
            subject TEXT NOT NULL,
            from_text TEXT NOT NULL,
            to_text TEXT NOT NULL,
            cc_text TEXT NOT NULL,
            bcc_text TEXT NOT NULL,
            preview TEXT NOT NULL,
            has_attachment INTEGER NOT NULL,
            message_id TEXT
        );
CREATE TABLE jmap_identities(
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            reply_to TEXT,
            bcc TEXT,
            text_signature TEXT NOT NULL,
            html_signature TEXT NOT NULL
        );
CREATE TABLE jmap_state(
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            seq INTEGER NOT NULL,
            min_seq INTEGER NOT NULL
        );
INSERT INTO "jmap_state" VALUES(1,27,0);
CREATE TABLE jmap_submissions(
            id TEXT PRIMARY KEY,
            identity_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            thread_id TEXT NOT NULL,
            envelope TEXT NOT NULL,
            send_at INTEGER NOT NULL,
            delivery_status TEXT NOT NULL,
            undo_status TEXT NOT NULL DEFAULT 'final',
            hold_id TEXT
        );
CREATE TABLE jmap_thread_refs(
            message_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL
        );
CREATE TABLE mailbox_metadata(
            folder_id INTEGER NOT NULL,
            entry TEXT NOT NULL COLLATE NOCASE,
            value TEXT NOT NULL,
            PRIMARY KEY(folder_id, entry),
            FOREIGN KEY(folder_id) REFERENCES folders(id) ON DELETE CASCADE
        );
CREATE TABLE messages(
            id INTEGER PRIMARY KEY,
            folder_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            subdir TEXT NOT NULL,
            uid INTEGER NOT NULL,
            flags TEXT NOT NULL,
            size INTEGER NOT NULL,
            internaldate INTEGER NOT NULL,
            internaldate_tz INTEGER NOT NULL DEFAULT 0,
            save_date INTEGER NOT NULL DEFAULT 0,
            modseq INTEGER NOT NULL DEFAULT 1,
            recent INTEGER NOT NULL DEFAULT 0,
            email_id TEXT,
            FOREIGN KEY(folder_id) REFERENCES folders(id) ON DELETE CASCADE
        );
INSERT INTO "messages" VALUES(1,1,'000000000000.bench','new',1,'["\\Seen"]',4098,1797954115,0,1797954115,5,0,'Mc79dd2a15e935add88429446');
INSERT INTO "messages" VALUES(2,1,'000000000001.bench','new',2,'["\\Seen"]',4104,1797954115,0,1797954115,6,0,'Meebd8ab2b9bdcda0c4ce501b');
INSERT INTO "messages" VALUES(3,1,'000000000002.bench','new',3,'["\\Seen"]',4097,1797954115,0,1797954115,7,0,'Ma068e3985462d30b5b13ad4d');
CREATE TABLE recent_recipients(
            address TEXT PRIMARY KEY COLLATE NOCASE,
            name TEXT NOT NULL,
            uses INTEGER NOT NULL,
            last_used INTEGER NOT NULL
        );
CREATE TABLE schema_version(version INTEGER NOT NULL);
INSERT INTO "schema_version" VALUES(2);
CREATE TABLE server_metadata(
            entry TEXT PRIMARY KEY COLLATE NOCASE,
            value TEXT NOT NULL
        );
CREATE TABLE subscriptions(
            name TEXT PRIMARY KEY
        );
INSERT INTO "subscriptions" VALUES('INBOX');
INSERT INTO "subscriptions" VALUES('Sent');
INSERT INTO "subscriptions" VALUES('Drafts');
INSERT INTO "subscriptions" VALUES('Trash');
INSERT INTO "subscriptions" VALUES('Junk');
INSERT INTO "subscriptions" VALUES('Archive');
CREATE TABLE urlauth_keys(
            mailbox_id TEXT PRIMARY KEY,
            access_key BLOB NOT NULL
        );
CREATE UNIQUE INDEX idx_messages_folder_filename
            ON messages(folder_id, filename);
CREATE UNIQUE INDEX idx_messages_folder_uid
            ON messages(folder_id, uid);
CREATE INDEX idx_expunges_folder_modseq
            ON expunges(folder_id, modseq);
CREATE UNIQUE INDEX idx_folders_mailbox_id ON folders(mailbox_id);
CREATE TRIGGER folders_assign_mailbox_id
                AFTER INSERT ON folders WHEN NEW.mailbox_id IS NULL
            BEGIN
                UPDATE folders SET mailbox_id = 'F' || lower(hex(randomblob(12)))
                    WHERE id = NEW.id;
            END;
CREATE TRIGGER messages_assign_email_id
                AFTER INSERT ON messages WHEN NEW.email_id IS NULL
            BEGIN
                UPDATE messages SET email_id = 'M' || lower(hex(randomblob(12)))
                    WHERE id = NEW.id;
            END;
CREATE INDEX idx_jmap_changes_seq ON jmap_changes(kind, seq);
CREATE INDEX idx_messages_email_id ON messages(email_id);
CREATE INDEX idx_jmap_emails_thread ON jmap_emails(thread_id);
CREATE TRIGGER jmap_message_inserted AFTER INSERT ON messages WHEN NEW.email_id IS NOT NULL BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Email', NEW.email_id, s.seq,
                CASE WHEN NOT EXISTS (SELECT 1 FROM messages o WHERE o.email_id = NEW.email_id AND o.id != NEW.id) THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.email_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE id = NEW.folder_id), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 1 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE id = NEW.folder_id) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 1 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_message_id_assigned AFTER UPDATE OF email_id ON messages
             WHEN OLD.email_id IS NULL AND NEW.email_id IS NOT NULL BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Email', NEW.email_id, s.seq,
                CASE WHEN NOT EXISTS (SELECT 1 FROM messages o WHERE o.email_id = NEW.email_id AND o.id != NEW.id) THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.email_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE id = NEW.folder_id), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 1 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE id = NEW.folder_id) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 1 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_message_changed AFTER UPDATE OF flags, folder_id ON messages
             WHEN OLD.email_id IS NOT NULL
              AND (OLD.flags IS NOT NEW.flags OR OLD.folder_id != NEW.folder_id) BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Email', NEW.email_id, s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.email_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE id = NEW.folder_id), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 1 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE id = NEW.folder_id) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 1 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE id = OLD.folder_id), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 1 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE id = OLD.folder_id) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 1 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_message_deleted AFTER DELETE ON messages WHEN OLD.email_id IS NOT NULL BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Email', OLD.email_id, s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN NOT EXISTS (SELECT 1 FROM messages WHERE email_id = OLD.email_id) THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND OLD.email_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE id = OLD.folder_id), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 1 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE id = OLD.folder_id) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 1 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;
                 DELETE FROM jmap_emails WHERE email_id = OLD.email_id
                   AND NOT EXISTS (SELECT 1 FROM messages WHERE email_id = OLD.email_id); END;
CREATE TRIGGER jmap_folder_inserted AFTER INSERT ON folders WHEN NEW.mailbox_id IS NOT NULL BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', NEW.mailbox_id, s.seq,
                CASE WHEN 1 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.mailbox_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_folder_id_assigned AFTER UPDATE OF mailbox_id ON folders
             WHEN OLD.mailbox_id IS NULL AND NEW.mailbox_id IS NOT NULL BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', NEW.mailbox_id, s.seq,
                CASE WHEN 1 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.mailbox_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_folder_changed AFTER UPDATE OF name, special_use ON folders
             WHEN OLD.name IS NOT NEW.name OR OLD.special_use IS NOT NEW.special_use BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', NEW.mailbox_id, s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.mailbox_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_folder_deleted AFTER DELETE ON folders WHEN OLD.mailbox_id IS NOT NULL BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', OLD.mailbox_id, s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 1 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND OLD.mailbox_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_subscribed AFTER INSERT ON subscriptions BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE name = NEW.name), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE name = NEW.name) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_unsubscribed AFTER DELETE ON subscriptions BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Mailbox', (SELECT mailbox_id FROM folders WHERE name = OLD.name), s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND (SELECT mailbox_id FROM folders WHERE name = OLD.name) IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_thread_member_added AFTER INSERT ON jmap_emails BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Thread', NEW.thread_id, s.seq,
                CASE WHEN NOT EXISTS (SELECT 1 FROM jmap_emails WHERE thread_id = NEW.thread_id
                             AND email_id != NEW.email_id) THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN 0 THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND NEW.thread_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE TRIGGER jmap_thread_member_removed AFTER DELETE ON jmap_emails BEGIN UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT 'Thread', OLD.thread_id, s.seq,
                CASE WHEN 0 THEN s.seq ELSE 0 END,
                CASE WHEN 0 THEN 0 ELSE s.seq END,
                CASE WHEN NOT EXISTS (SELECT 1 FROM jmap_emails WHERE thread_id = OLD.thread_id) THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND OLD.thread_id IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN 0 THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at; END;
CREATE INDEX idx_dav_objects_uid ON dav_objects(collection_id, uid);
CREATE INDEX idx_dav_objects_modseq ON dav_objects(collection_id, modseq);
DELETE FROM "sqlite_sequence";
COMMIT;
