import {and, desc, eq, sql} from 'drizzle-orm';
import {db} from './index.ts';
import {
  assessmentRequests,
  auditLogs,
  bookmarks,
  labProgress,
  notes,
  socCases,
  users,
  workspaceTasks,
} from './schema.ts';

export async function getOrCreateUser(
  uid: string,
  email: string,
  displayName?: string,
  photoUrl?: string | null,
) {
  try {
    const cleanName = displayName?.trim() || email.split('@')[0] || 'Security Analyst';
    const result = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName: cleanName,
        photoUrl: photoUrl ?? null,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email,
          displayName: cleanName,
          photoUrl: photoUrl ?? null,
          updatedAt: new Date(),
        },
      })
      .returning();
    return result[0];
  } catch (error) {
    console.error('Database user upsert failed:', error);
    throw new Error('Failed to synchronize user profile.', {cause: error});
  }
}

export async function getUserProfileBundle(uid: string) {
  try {
    const userRows = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
    const user = userRows[0];
    if (!user) return null;

    const [completedLabs, userBookmarks, userNotes, userCases, userTasks, userAuditLogs] =
      await Promise.all([
        db
          .select()
          .from(labProgress)
          .where(eq(labProgress.userId, user.id))
          .orderBy(desc(labProgress.completedAt)),
        db
          .select()
          .from(bookmarks)
          .where(eq(bookmarks.userId, user.id))
          .orderBy(desc(bookmarks.createdAt)),
        db
          .select()
          .from(notes)
          .where(eq(notes.userId, user.id))
          .orderBy(desc(notes.updatedAt)),
        db
          .select()
          .from(socCases)
          .where(eq(socCases.userId, user.id))
          .orderBy(desc(socCases.updatedAt)),
        db
          .select()
          .from(workspaceTasks)
          .where(eq(workspaceTasks.userId, user.id))
          .orderBy(desc(workspaceTasks.createdAt)),
        db
          .select()
          .from(auditLogs)
          .where(eq(auditLogs.userId, user.id))
          .orderBy(desc(auditLogs.createdAt))
          .limit(30),
      ]);

    return {
      user,
      completedLabs,
      bookmarks: userBookmarks,
      notes: userNotes,
      socCases: userCases,
      tasks: userTasks,
      auditLogs: userAuditLogs,
    };
  } catch (error) {
    console.error('Failed to load user profile bundle:', error);
    throw new Error('Failed to load user workspace data.', {cause: error});
  }
}

export async function recordAuditLog(
  userId: number,
  action: string,
  target: string,
  outcome = 'Allowed',
) {
  try {
    const [entry] = await db
      .insert(auditLogs)
      .values({userId, action, target, outcome})
      .returning();
    return entry;
  } catch (error) {
    console.error('Failed to record audit log:', error);
    return null;
  }
}

export async function getUserAuditLogs(userId: number) {
  return db
    .select()
    .from(auditLogs)
    .where(eq(auditLogs.userId, userId))
    .orderBy(desc(auditLogs.createdAt))
    .limit(50);
}

export async function recordLabCompletion(userId: number, labId: string, xpReward: number) {
  try {
    const existing = await db
      .select()
      .from(labProgress)
      .where(and(eq(labProgress.userId, userId), eq(labProgress.labId, labId)))
      .limit(1);

    if (existing.length > 0) {
      return {alreadyCompleted: true, record: existing[0]};
    }

    const [record] = await db
      .insert(labProgress)
      .values({
        userId,
        labId,
        status: 'completed',
        score: 100,
      })
      .returning();

    const [updatedUser] = await db
      .update(users)
      .set({
        xp: sql`${users.xp} + ${xpReward}`,
        updatedAt: new Date(),
      })
      .where(eq(users.id, userId))
      .returning();

    await recordAuditLog(userId, 'LAB_COMPLETED', labId, 'Verified');

    return {alreadyCompleted: false, record, xp: updatedUser?.xp ?? 0};
  } catch (error) {
    console.error('Failed to record lab completion:', error);
    throw new Error('Failed to save lab completion.', {cause: error});
  }
}

export async function toggleUserBookmark(
  userId: number,
  itemType: string,
  itemId: string,
  title: string,
) {
  try {
    const existing = await db
      .select()
      .from(bookmarks)
      .where(
        and(
          eq(bookmarks.userId, userId),
          eq(bookmarks.itemType, itemType),
          eq(bookmarks.itemId, itemId),
        ),
      )
      .limit(1);

    if (existing.length > 0) {
      await db.delete(bookmarks).where(eq(bookmarks.id, existing[0].id));
      return {bookmarked: false};
    }

    const [created] = await db
      .insert(bookmarks)
      .values({userId, itemType, itemId, title})
      .returning();
    return {bookmarked: true, bookmark: created};
  } catch (error) {
    console.error('Failed to toggle bookmark:', error);
    throw new Error('Failed to update bookmark.', {cause: error});
  }
}

export async function createUserNote(
  userId: number,
  title: string,
  content: string,
  category: string,
  encrypted = false,
) {
  try {
    const [created] = await db
      .insert(notes)
      .values({userId, title, content, category, encrypted})
      .returning();
    await recordAuditLog(
      userId,
      encrypted ? 'E2E_NOTE_CREATED' : 'NOTE_CREATED',
      title.slice(0, 80),
      'Allowed',
    );
    return created;
  } catch (error) {
    console.error('Failed to create note:', error);
    throw new Error('Failed to save note.', {cause: error});
  }
}

export async function deleteUserNote(userId: number, noteId: number) {
  try {
    const deleted = await db
      .delete(notes)
      .where(and(eq(notes.id, noteId), eq(notes.userId, userId)))
      .returning();
    return deleted.length > 0;
  } catch (error) {
    console.error('Failed to delete note:', error);
    throw new Error('Failed to delete note.', {cause: error});
  }
}

export async function listSocCases(userId: number) {
  return db
    .select()
    .from(socCases)
    .where(eq(socCases.userId, userId))
    .orderBy(desc(socCases.updatedAt));
}

export async function createSocCase(
  userId: number,
  input: {
    title: string;
    severity: string;
    status: string;
    assignee: string;
    iocSummary: string;
    mitreTactic: string;
    notes: string;
  },
) {
  const caseCode = `INC-${new Date().getFullYear()}-${String(Math.floor(1000 + Math.random() * 9000))}`;
  const [created] = await db
    .insert(socCases)
    .values({
      userId,
      caseCode,
      ...input,
    })
    .returning();
  await recordAuditLog(userId, 'SOC_CASE_OPENED', `${caseCode}: ${input.title.slice(0, 60)}`, 'Allowed');
  return created;
}

export async function updateSocCaseStatus(userId: number, caseId: number, status: string) {
  const [updated] = await db
    .update(socCases)
    .set({status, updatedAt: new Date()})
    .where(and(eq(socCases.id, caseId), eq(socCases.userId, userId)))
    .returning();
  if (updated) {
    await recordAuditLog(userId, 'SOC_CASE_UPDATED', `${updated.caseCode} -> ${status}`, 'Allowed');
  }
  return updated ?? null;
}

export async function deleteSocCase(userId: number, caseId: number) {
  const deleted = await db
    .delete(socCases)
    .where(and(eq(socCases.id, caseId), eq(socCases.userId, userId)))
    .returning();
  return deleted.length > 0;
}

export async function listWorkspaceTasks(userId: number) {
  return db
    .select()
    .from(workspaceTasks)
    .where(eq(workspaceTasks.userId, userId))
    .orderBy(desc(workspaceTasks.createdAt));
}

export async function createWorkspaceTask(
  userId: number,
  input: {title: string; category: string; dueDate: string; priority: string},
) {
  const [created] = await db
    .insert(workspaceTasks)
    .values({userId, ...input})
    .returning();
  return created;
}

export async function toggleWorkspaceTask(userId: number, taskId: number, completed: boolean) {
  const [updated] = await db
    .update(workspaceTasks)
    .set({completed})
    .where(and(eq(workspaceTasks.id, taskId), eq(workspaceTasks.userId, userId)))
    .returning();
  return updated ?? null;
}

export async function deleteWorkspaceTask(userId: number, taskId: number) {
  const deleted = await db
    .delete(workspaceTasks)
    .where(and(eq(workspaceTasks.id, taskId), eq(workspaceTasks.userId, userId)))
    .returning();
  return deleted.length > 0;
}

export async function createAssessmentRequest(input: {
  name: string;
  email: string;
  organization: string;
  serviceType: string;
  scope: string;
}) {
  try {
    const [created] = await db.insert(assessmentRequests).values(input).returning();
    return created;
  } catch (error) {
    console.error('Failed to create assessment request:', error);
    throw new Error('Failed to submit security assessment request.', {cause: error});
  }
}
