package inventory

import (
	"container/list"
	"sync"
)

// texts holds the texts last read, up to a budget of bytes, so that a file
// asked for again soon is not opened again. With no budget it holds none.
type texts struct {
	budget int64

	mu    sync.Mutex
	size  int64
	order *list.List
	at    map[string]*list.Element
}

type heldText struct {
	path, text string
}

// offer holds a text, and lets go of those read longest ago to stay within
// the budget. A text larger than the budget is not held.
func (t *texts) offer(path, text string) {
	if int64(len(text)) > t.budget || t.budget <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.order == nil {
		t.order, t.at = list.New(), map[string]*list.Element{}
	}
	if e, held := t.at[path]; held {
		t.order.MoveToFront(e)
		return
	}
	t.at[path] = t.order.PushFront(heldText{path: path, text: text})
	t.size += int64(len(text))
	for t.size > t.budget {
		last := t.order.Back()
		gone := t.order.Remove(last).(heldText)
		delete(t.at, gone.path)
		t.size -= int64(len(gone.text))
	}
}

// of returns a text that is held, and marks it as read last.
func (t *texts) of(path string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, held := t.at[path]
	if !held {
		return "", false
	}
	t.order.MoveToFront(e)
	return e.Value.(heldText).text, true
}
