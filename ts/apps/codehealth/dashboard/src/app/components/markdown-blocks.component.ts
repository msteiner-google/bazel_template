import { Component, Input } from '@angular/core';
import {
  parseSafeMarkdownBlocks,
  type MarkdownBlock,
  type MarkdownInlineSpan,
} from '@polyglot/codehealth-api-client';

@Component({
  selector: 'ch-markdown-blocks',
  standalone: true,
  styles: [
    `
      .md-root {
        color: var(--text-primary);
        font-size: 0.94rem;
        line-height: 1.6;
      }

      .md-h1 {
        font-size: 1.15rem;
        font-weight: 700;
        margin: 0.75rem 0 0.4rem;
      }

      .md-h2 {
        font-size: 1.03rem;
        font-weight: 700;
        margin: 0.75rem 0 0.35rem;
      }

      .md-h3 {
        font-size: 0.95rem;
        font-weight: 700;
        margin: 0.65rem 0 0.3rem;
      }

      .md-p {
        margin: 0.45rem 0;
      }

      .md-list {
        margin: 0.45rem 0;
        padding-left: 1.4rem;
      }

      .md-list li {
        margin: 0.25rem 0;
      }

      .md-empty {
        margin: 0;
        color: var(--text-muted);
        font-style: italic;
      }
    `,
  ],
  template: `
    <div class="md-root">
      @if (blocks.length === 0) {
        <p class="md-empty">{{ emptyMessage }}</p>
      } @else {
        @for (block of blocks; track $index) {
          @switch (block.kind) {
            @case ('heading') {
              @if (block.level === 1) {
                <h3 class="md-h1">
                  @for (span of block.spans; track $index) {
                    @switch (span.kind) {
                      @case ('code') {
                        <code>{{ span.text }}</code>
                      }
                      @case ('bold') {
                        <strong>{{ span.text }}</strong>
                      }
                      @default {
                        {{ span.text }}
                      }
                    }
                  }
                </h3>
              } @else if (block.level === 2) {
                <h4 class="md-h2">
                  @for (span of block.spans; track $index) {
                    @switch (span.kind) {
                      @case ('code') {
                        <code>{{ span.text }}</code>
                      }
                      @case ('bold') {
                        <strong>{{ span.text }}</strong>
                      }
                      @default {
                        {{ span.text }}
                      }
                    }
                  }
                </h4>
              } @else {
                <h5 class="md-h3">
                  @for (span of block.spans; track $index) {
                    @switch (span.kind) {
                      @case ('code') {
                        <code>{{ span.text }}</code>
                      }
                      @case ('bold') {
                        <strong>{{ span.text }}</strong>
                      }
                      @default {
                        {{ span.text }}
                      }
                    }
                  }
                </h5>
              }
            }
            @case ('paragraph') {
              <p class="md-p">
                @for (span of block.spans; track $index) {
                  @switch (span.kind) {
                    @case ('code') {
                      <code>{{ span.text }}</code>
                    }
                    @case ('bold') {
                      <strong>{{ span.text }}</strong>
                    }
                    @default {
                      {{ span.text }}
                    }
                  }
                }
              </p>
            }
            @case ('bullet_list') {
              <ul class="md-list">
                @for (item of block.items; track $index) {
                  <li>
                    @for (span of asSpans(item); track $index) {
                      @switch (span.kind) {
                        @case ('code') {
                          <code>{{ span.text }}</code>
                        }
                        @case ('bold') {
                          <strong>{{ span.text }}</strong>
                        }
                        @default {
                          {{ span.text }}
                        }
                      }
                    }
                  </li>
                }
              </ul>
            }
            @case ('ordered_list') {
              <ol class="md-list">
                @for (item of block.items; track $index) {
                  <li>
                    @for (span of asSpans(item); track $index) {
                      @switch (span.kind) {
                        @case ('code') {
                          <code>{{ span.text }}</code>
                        }
                        @case ('bold') {
                          <strong>{{ span.text }}</strong>
                        }
                        @default {
                          {{ span.text }}
                        }
                      }
                    }
                  </li>
                }
              </ol>
            }
          }
        }
      }
    </div>
  `,
})
export class MarkdownBlocksComponent {
  @Input() set content(value: string | null | undefined) {
    this.blocks = parseSafeMarkdownBlocks(value ?? '');
  }

  @Input() emptyMessage = 'No summary provided.';

  protected blocks: MarkdownBlock[] = [];

  protected asSpans(spans: MarkdownInlineSpan[]): MarkdownInlineSpan[] {
    return spans;
  }
}
