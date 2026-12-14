import {relations} from 'drizzle-orm';
import {boolean, integer, pgTable, serial, text, timestamp, uniqueIndex} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('Security Analyst'),
  photoUrl: text('photo_url'),
  xp: integer('xp').notNull().default(250),
  role: text('role').notNull().default('Security Researcher'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const labProgress = pgTable(
  'lab_progress',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .references(() => users.id, {onDelete: 'cascade'})
      .notNull(),
    labId: text('lab_id').notNull(),
    status: text('status').notNull().default('completed'),
    score: integer('score').notNull().default(100),
    completedAt: timestamp('completed_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('lab_progress_user_lab_idx').on(table.userId, table.labId)],
);

export const bookmarks = pgTable(
  'bookmarks',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .references(() => users.id, {onDelete: 'cascade'})
      .notNull(),
    itemType: text('item_type').notNull(),
    itemId: text('item_id').notNull(),
    title: text('title').notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('bookmarks_user_item_idx').on(table.userId, table.itemType, table.itemId)],
);

export const notes = pgTable('notes', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, {onDelete: 'cascade'})
    .notNull(),
  title: text('title').notNull(),
  content: text('content').notNull(),
  category: text('category').notNull().default('General'),
  encrypted: boolean('encrypted').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const socCases = pgTable('soc_cases', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, {onDelete: 'cascade'})
    .notNull(),
  caseCode: text('case_code').notNull(),
  title: text('title').notNull(),
  severity: text('severity').notNull().default('High'),
  status: text('status').notNull().default('Investigating'),
  assignee: text('assignee').notNull().default('SOC Tier 2'),
  iocSummary: text('ioc_summary').notNull().default(''),
  mitreTactic: text('mitre_tactic').notNull().default('Initial Access'),
  notes: text('notes').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const workspaceTasks = pgTable('workspace_tasks', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, {onDelete: 'cascade'})
    .notNull(),
  title: text('title').notNull(),
  category: text('category').notNull().default('Study Plan'),
  dueDate: text('due_date').notNull().default(''),
  priority: text('priority').notNull().default('Medium'),
  completed: boolean('completed').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, {onDelete: 'cascade'})
    .notNull(),
  action: text('action').notNull(),
  target: text('target').notNull(),
  outcome: text('outcome').notNull().default('Allowed'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const assessmentRequests = pgTable('assessment_requests', {
  id: serial('id').primaryKey(),
  name: text('name').notNull(),
  email: text('email').notNull(),
  organization: text('organization').notNull(),
  serviceType: text('service_type').notNull(),
  scope: text('scope').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({many}) => ({
  labProgress: many(labProgress),
  bookmarks: many(bookmarks),
  notes: many(notes),
  socCases: many(socCases),
  workspaceTasks: many(workspaceTasks),
  auditLogs: many(auditLogs),
}));

export const labProgressRelations = relations(labProgress, ({one}) => ({
  user: one(users, {
    fields: [labProgress.userId],
    references: [users.id],
  }),
}));

export const bookmarksRelations = relations(bookmarks, ({one}) => ({
  user: one(users, {
    fields: [bookmarks.userId],
    references: [users.id],
  }),
}));

export const notesRelations = relations(notes, ({one}) => ({
  user: one(users, {
    fields: [notes.userId],
    references: [users.id],
  }),
}));

export const socCasesRelations = relations(socCases, ({one}) => ({
  user: one(users, {
    fields: [socCases.userId],
    references: [users.id],
  }),
}));

export const workspaceTasksRelations = relations(workspaceTasks, ({one}) => ({
  user: one(users, {
    fields: [workspaceTasks.userId],
    references: [users.id],
  }),
}));

export const auditLogsRelations = relations(auditLogs, ({one}) => ({
  user: one(users, {
    fields: [auditLogs.userId],
    references: [users.id],
  }),
}));
